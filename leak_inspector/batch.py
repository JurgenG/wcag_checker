# wcag_checker — record a real human-driven browsing session and audit
# the visited pages for WCAG 2.2 accessibility conformance.
# Copyright (C) 2026 Jurgen Gaeremyn
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""Non-interactive batch audit over a list of URLs.

Audits every URL in a plain-text list (one URL per line; ``#`` comments
and blank lines skipped) using the same one-shot flow as
``wcag-checker --once`` — open the page, wait for it to settle, run
axe-core plus the keyboard/focus checks, and capture per-finding element
screenshots. One Firefox is reused across the whole list; a site that
fails (timeout, crash, no axe injection) is recorded and the run
continues. When the browser itself has died, a fresh one is launched
before the next site.

Each site gets its own subdirectory of the output directory with the full
report set (via :func:`.session.write_reports`); an aggregate
``summary.{json,md,html}`` at the top level carries one row per site with
its finding counts or its failure. The summary is rewritten after every
site, so an interrupted run still leaves one covering the sites done so
far. The rendering helpers are pure
(``list[SiteResult]`` in, strings out) and unit-tested; :func:`run_batch`
owns the live browser.

Unattended note: batch runs default to a visible browser (accurate focus
behaviour), like the interactive tool — pass ``headless=True`` for a
hidden run, accepting that the focus/keyboard checks are less reliable
without a real display.
"""

from __future__ import annotations

import csv
import html
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .capture.driver import launch_driver
from .i18n import N_, SOURCE_LANG, tr
from .session import (
    DEFAULT_FORMATS,
    SCREENSHOT_DIRNAME,
    _window_open,
    audit_page,
    capture_text_view,
    domain_slug,
    wait_until_settled,
    write_reports,
)
from .wcag import reporter


#: Seconds a site may take to load before it is recorded as failed. The
#: WebDriver default (300 s) lets a few hanging sites stall a long list
#: for hours.
PAGE_LOAD_TIMEOUT = 30


@dataclass(frozen=True)
class SiteResult:
    """Outcome of auditing one URL in a batch.

    ``status`` is ``"audited"`` or ``"failed"``. For a failed site
    ``error`` holds the exception text and the counts are zero; for an
    audited site ``error`` is ``None`` and the counts summarize its
    findings. ``slug`` is the site's output subdirectory name; ``name`` is
    the optional display label from a 2-column list (else ``None``).
    ``report`` is the site's HTML report path relative to the batch output
    directory (e.g. ``a.be/report.html``), or ``None`` when no HTML report
    was written (a failed site, or ``html`` not among the formats).
    """

    url: str
    slug: str
    name: str | None
    status: str
    error: str | None
    error_count: int
    warning_count: int
    needs_review_count: int
    criteria_with_findings: int
    report: str | None = None


@dataclass(frozen=True)
class BatchResult:
    """Outcome of a batch run: the per-site results plus written files."""

    sites: tuple[SiteResult, ...]
    output_dir: Path
    generated_at: str | None
    source: str | None
    written: dict[str, Path]


def read_urls(path: Path | str) -> list[tuple[str | None, str]]:
    """Read a URL list file, returning ``(name, url)`` pairs.

    Two formats are accepted and may be mixed:

    * **One URL per line** → ``(None, url)``.
    * **Two comma-separated columns** (e.g. the municipalities dataset's
      ``naam,website``) → the field that looks like an ``http(s)`` URL is
      the site to audit, the other field its display name → ``(name, url)``.

    Blank lines, ``#`` comments, and any row with no ``http(s)`` field (so
    a ``naam,website`` header, or stray text) are skipped. Order-preserving;
    duplicates by URL are dropped, keeping the first-seen name.
    """
    seen: dict[str, str | None] = {}
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = [f.strip() for f in next(csv.reader([line]))]
        url_idx = next(
            (
                i
                for i, f in enumerate(fields)
                if f.lower().startswith(("http://", "https://"))
            ),
            None,
        )
        if url_idx is None:
            continue  # header row, or a line carrying no URL
        url = fields[url_idx]
        if url in seen:
            continue
        seen[url] = next(
            (f for i, f in enumerate(fields) if i != url_idx and f), None
        )
    return [(name, url) for url, name in seen.items()]


def site_slug(url: str, taken: set[str]) -> str:
    """Return a filesystem-safe, unique subdirectory name for ``url``.

    Derived from the host via :func:`.session.domain_slug` (path/query
    dropped; characters outside ``[a-z0-9._-]`` become ``-``). If the
    resulting name is already in ``taken``, a ``-2``, ``-3`` … suffix is
    appended so two URLs never share an output directory. The chosen name
    is added to ``taken``.
    """
    base = domain_slug(url)
    slug = base
    n = 1
    while slug in taken:
        n += 1
        slug = f"{base}-{n}"
    taken.add(slug)
    return slug


def run_batch(
    urls: list[tuple[str | None, str]],
    output_dir: Path | str,
    *,
    headless: bool = False,
    width: int | None = None,
    limit: int | None = None,
    source: str | None = None,
    formats: tuple[str, ...] = DEFAULT_FORMATS,
    lang: str = SOURCE_LANG,
) -> BatchResult:
    """Audit each ``(name, url)`` into its own subdirectory + write a summary.

    ``urls`` is a list of ``(name, url)`` pairs from :func:`read_urls` (the
    name is ``None`` for a plain URL list, or the label from a 2-column
    list). Reuses one Firefox for the whole list (sequential); each site
    runs the one-shot audit flow, and any site that raises is recorded as
    ``"failed"`` and the run continues. ``limit`` caps how many are audited
    (the first N); ``source`` labels the summary; ``formats`` selects the
    per-site report format(s); ``width``, if given, resizes the window to
    that pixel width so every site is audited at a responsive/mobile
    layout. ``lang`` is the language of the reports and the summary.
    Before each site the browser is checked; if it has died (crash, killed
    geckodriver) a fresh one is launched, so one crash does not fail every
    remaining site. ``summary.*`` is written before the first site and
    rewritten after each one, so an interrupted run keeps a summary of
    what it finished. Returns a :class:`BatchResult`; the per-site reports
    and the ``summary.*`` files are written under ``output_dir``.
    """
    out = Path(output_dir)
    selected = urls if limit is None else urls[:limit]
    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    taken: set[str] = set()
    sites: list[SiteResult] = []
    summary_kw = {"generated_at": generated_at, "source": source, "lang": lang}
    written = write_summary(out, sites, **summary_kw)
    launched = launch_driver(headless=headless, width=width, lang=lang)
    try:
        for name, url in selected:
            if not _window_open(launched.driver):
                launched.close()
                launched = launch_driver(headless=headless, width=width, lang=lang)
            slug = site_slug(url, taken)
            sites.append(
                _audit_site(
                    launched.driver, name, url, slug, out / slug, generated_at,
                    formats, lang,
                )
            )
            written = write_summary(out, sites, **summary_kw)
    finally:
        launched.close()
    return BatchResult(
        sites=tuple(sites),
        output_dir=out,
        generated_at=generated_at,
        source=source,
        written=written,
    )


def _audit_site(
    driver,
    name: str | None,
    url: str,
    slug: str,
    site_dir: Path,
    generated_at: str,
    formats: tuple[str, ...],
    lang: str,
) -> SiteResult:
    """Audit one site into ``site_dir``; never raises — failures are recorded.

    ``name`` (if given) titles the per-site report and labels the site in
    the summary; ``url`` is what gets audited. A page that does not load
    within :data:`PAGE_LOAD_TIMEOUT` seconds is recorded as failed.
    """
    try:
        # Set per site so a relaunched browser gets it too.
        driver.set_page_load_timeout(PAGE_LOAD_TIMEOUT)
        driver.get(url)
        audited_url = wait_until_settled(driver)
        findings = audit_page(
            driver, audited_url, site_dir / SCREENSHOT_DIRNAME, lang=lang
        )
        view = capture_text_view(driver, audited_url)
        reports = write_reports(
            site_dir,
            findings,
            [audited_url],
            generated_at=generated_at,
            formats=formats,
            title=name,
            text_views=[view] if view is not None else [],
            lang=lang,
        )
        sev = reporter.build_report(findings, urls=[audited_url]).summary
        return SiteResult(
            url=url,
            slug=slug,
            name=name,
            status="audited",
            error=None,
            error_count=sev.findings_by_severity["error"],
            warning_count=sev.findings_by_severity["warning"],
            needs_review_count=sev.findings_by_severity["needs-review"],
            criteria_with_findings=sev.criteria_with_findings,
            report=f"{slug}/report.html" if "report.html" in reports else None,
        )
    except Exception as exc:  # noqa: BLE001 - one bad site must not stop the batch
        return SiteResult(
            url=url,
            slug=slug,
            name=name,
            status="failed",
            error=_short_error(exc),
            error_count=0,
            warning_count=0,
            needs_review_count=0,
            criteria_with_findings=0,
        )


def _short_error(exc: Exception) -> str:
    """Reduce an exception to a single, table-safe line.

    Selenium errors carry a multi-line stacktrace in ``str(exc)``; keep
    only the first line (the message) so the summary's Markdown table and
    HTML rows stay intact, capped to a sensible length.
    """
    first = str(exc).splitlines()[0].strip() if str(exc).strip() else ""
    message = f"{type(exc).__name__}: {first}" if first else type(exc).__name__
    return message if len(message) <= 200 else message[:197] + "..."


#: Repeated in every summary format, mirroring the per-page report disclaimer.
SUMMARY_DISCLAIMER = N_(
    "A clean automated run does not imply WCAG 2.2 AA conformance. These "
    "per-site totals count only automated findings; every site still needs "
    "the manual-review checklist worked through before any conformance claim."
)


def write_summary(
    output_dir: Path | str,
    sites: list[SiteResult],
    *,
    generated_at: str | None = None,
    source: str | None = None,
    lang: str = SOURCE_LANG,
) -> dict[str, Path]:
    """Render and write ``summary.{json,md,html}`` to ``output_dir``.

    Pure output seam (no driver, no network); creates ``output_dir`` if
    needed and returns a basename→path map. Written in ``lang``.
    """
    kw = {"generated_at": generated_at, "source": source, "lang": lang}
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    payloads = {
        "summary.json": render_summary_json(sites, **kw),
        "summary.md": render_summary_markdown(sites, **kw),
        "summary.html": render_summary_html(sites, **kw),
    }
    written: dict[str, Path] = {}
    for name, text in payloads.items():
        path = out / name
        path.write_text(text, encoding="utf-8")
        written[name] = path
    return written


def _counts(sites: list[SiteResult]) -> tuple[int, int]:
    """Return (audited, failed) site counts."""
    audited = sum(1 for s in sites if s.status == "audited")
    return audited, len(sites) - audited


#: Column headers of the summary table.
_SUMMARY_HEADERS: tuple[str, ...] = (
    N_("Site"),
    N_("Status"),
    N_("Criteria"),
    N_("Error"),
    N_("Warning"),
    N_("Needs-review"),
)


def _totals_line(lang: str, total: int, audited: int, failed: int) -> str:
    """'N site(s): N audited, N failed.' in ``lang``."""
    return tr(
        lang,
        "{total} site(s): {audited} audited, {failed} failed.",
        total=total,
        audited=audited,
        failed=failed,
    )


def _site_label(site: SiteResult) -> str:
    """Display label for a site: its name if it has one, else its URL."""
    return site.name or site.url


def render_summary_json(
    sites: list[SiteResult],
    *,
    generated_at: str | None = None,
    source: str | None = None,
    lang: str = SOURCE_LANG,
) -> str:
    """Render the canonical ``summary.json`` string; the disclaimer is in ``lang``."""
    audited, failed = _counts(sites)
    payload = {
        "lang": lang,
        "generated_at": generated_at,
        "source": source,
        "disclaimer": tr(lang, SUMMARY_DISCLAIMER),
        "totals": {"sites": len(sites), "audited": audited, "failed": failed},
        "sites": [
            {
                "name": s.name,
                "url": s.url,
                "slug": s.slug,
                "status": s.status,
                "error": s.error,
                "report": s.report,
                "findings": {
                    "error": s.error_count,
                    "warning": s.warning_count,
                    "needs-review": s.needs_review_count,
                },
                "criteria_with_findings": s.criteria_with_findings,
            }
            for s in sites
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_summary_markdown(
    sites: list[SiteResult],
    *,
    generated_at: str | None = None,
    source: str | None = None,
    lang: str = SOURCE_LANG,
) -> str:
    """Render the aggregate summary as a Markdown table, in ``lang``."""
    audited, failed = _counts(sites)
    lines = [f"# {tr(lang, 'WCAG 2.2 AA batch audit')}", ""]
    if generated_at:
        lines.append(f"_{tr(lang, 'Generated: {when}', when=generated_at)}_")
        lines.append("")
    if source:
        lines.append(tr(lang, "Source: {source}", source=f"`{source}`"))
        lines.append("")
    lines.append(_totals_line(lang, len(sites), audited, failed))
    lines.append("")
    lines.append(f"> {tr(lang, SUMMARY_DISCLAIMER)}")
    lines.append("")
    lines.append("| " + " | ".join(tr(lang, h) for h in _SUMMARY_HEADERS) + " |")
    lines.append("| --- | --- | ---: | ---: | ---: | ---: |")
    for s in sites:
        detail = f"<br>{_md_cell(s.url)}" if s.name else ""
        name = _md_cell(_site_label(s))
        if s.status == "audited":
            label = f"[{name}]({s.report})" if s.report else name
            lines.append(
                f"| {label}{detail} "
                f"| {tr(lang, 'audited')} "
                f"| {s.criteria_with_findings} | {s.error_count} "
                f"| {s.warning_count} | {s.needs_review_count} |"
            )
        else:
            lines.append(
                f"| {name}{detail} | **{tr(lang, 'failed')}**: {_md_cell(s.error or '')} "
                "| – | – | – | – |"
            )
    return "\n".join(lines).rstrip() + "\n"


def _md_cell(text: str) -> str:
    """Escape ``|`` so ``text`` stays inside one Markdown table cell."""
    return text.replace("|", "\\|")


def render_summary_html(
    sites: list[SiteResult],
    *,
    generated_at: str | None = None,
    source: str | None = None,
    lang: str = SOURCE_LANG,
) -> str:
    """Render a self-contained HTML summary (inline CSS; links to per-site reports).

    Written in ``lang``; the page's ``lang`` attribute matches.
    """
    audited, failed = _counts(sites)
    rows: list[str] = []
    for s in sites:
        detail = (
            f"<br><span class='url'>{html.escape(s.url)}</span>" if s.name else ""
        )
        if s.status == "audited":
            link = (
                f"<a href='{html.escape(s.report, quote=True)}'>"
                f"{html.escape(_site_label(s))}</a>"
                if s.report
                else html.escape(_site_label(s))
            )
            rows.append(
                "<tr>"
                f"<td>{link}{detail}</td>"
                f"<td class='ok'>{html.escape(tr(lang, 'audited'))}</td>"
                f"<td>{s.criteria_with_findings}</td><td>{s.error_count}</td>"
                f"<td>{s.warning_count}</td><td>{s.needs_review_count}</td></tr>"
            )
        else:
            rows.append(
                "<tr>"
                f"<td>{html.escape(_site_label(s))}{detail}</td>"
                f"<td class='fail'>{html.escape(tr(lang, 'failed'))}: "
                f"{html.escape(s.error or '')}</td>"
                "<td>–</td><td>–</td><td>–</td><td>–</td></tr>"
            )
    generated = (
        f"<p class='meta'>{html.escape(tr(lang, 'Generated: {when}', when=generated_at))}</p>"
        if generated_at
        else ""
    )
    src = (
        f"<p class='meta'>{html.escape(tr(lang, 'Source: {source}', source=source))}</p>"
        if source
        else ""
    )
    headers = "".join(f"<th>{html.escape(tr(lang, h))}</th>" for h in _SUMMARY_HEADERS)
    return _SUMMARY_HTML_TEMPLATE.format(
        lang=html.escape(lang, quote=True),
        title=html.escape(tr(lang, "WCAG 2.2 AA batch audit")),
        generated=generated,
        source=src,
        totals=html.escape(_totals_line(lang, len(sites), audited, failed)),
        disclaimer=html.escape(tr(lang, SUMMARY_DISCLAIMER)),
        headers=headers,
        rows="".join(rows),
    )


#: Self-contained page shell for :func:`render_summary_html`. Literal
#: ``{`` / ``}`` in the CSS are doubled so ``str.format`` leaves them be.
_SUMMARY_HTML_TEMPLATE = """\
<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #1a1a1a; }}
.meta {{ color: #555; }}
.disclaimer {{ background: #fff8e1; border-left: 4px solid #f0ad4e;
  padding: 0.75rem 1rem; margin: 1rem 0; }}
table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
th, td {{ border: 1px solid #ddd; padding: 0.4rem 0.6rem; text-align: left;
  font-size: 0.9rem; }}
th {{ background: #f4f4f4; }}
td.ok {{ color: #0a5; }}
td.fail {{ color: #842029; }}
.url {{ color: #667; font-size: 0.85em; }}
</style>
</head>
<body>
<h1>{title}</h1>
{generated}
{source}
<p class="disclaimer">{disclaimer}</p>
<p>{totals}</p>
<table>
<thead><tr>{headers}</tr></thead>
<tbody>{rows}</tbody>
</table>
</body>
</html>
"""


__all__ = [
    "BatchResult",
    "SiteResult",
    "SUMMARY_DISCLAIMER",
    "read_urls",
    "render_summary_html",
    "render_summary_json",
    "render_summary_markdown",
    "run_batch",
    "site_slug",
    "write_summary",
]
