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

"""Orchestrate a live audit session: capture → per-page audit → report.

Wires the reused capture layer to the WCAG audit engines. It opens a
visible Firefox, installs the audit hotkey (see :mod:`.capture.hotkey`),
and on each press audits the page as it is rendered at that instant —
axe-core plus the keyboard/focus, media, and reflow checks — accumulating
findings across every page the operator marks. When the window closes, it
writes the report (JSON + text + Markdown + HTML) and the manual-review
checklist into a per-domain subdirectory of the output directory
(``<out>/<host>/``), with a ``YYYYMMDDHHMMSS_`` timestamp on each filename so
repeated audits of the same site do not overwrite one another.

The hotkey is detected by polling: each loop tick runs one script per
open tab (via :class:`~.capture.hotkey.HotkeyWatcher`) that both installs
the in-page keydown listener and reads how many times it fired; a press
in another tab switches the driver to that tab before the audit.
Everything — the poll, the audits, the window-close check — runs on the
main thread, so there is no cross-thread state to guard.

The pure output assembly (:func:`write_reports`) and the audit loop
(:func:`_run_audit_loop`, driver-agnostic via injected audit/poll
functions) are unit-tested; the live wiring in :func:`run_session` is
smoke-tested.
"""

from __future__ import annotations

import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from selenium.common.exceptions import WebDriverException

from .capture.driver import launch_driver
from .capture.hotkey import DEFAULT_HOTKEY, HotkeyWatcher
from .i18n import SOURCE_LANG
from .wcag import (
    axe_runner,
    content,
    keyboard_nav,
    manual_checklist,
    media,
    pointers,
    reflow,
    reporter,
    screenshot,
    text_view,
)
from .wcag.core import Finding
from .wcag.text_view import PageTextView

#: Subdirectory of the output directory that per-finding element
#: screenshots are written to.
SCREENSHOT_DIRNAME = "screenshots"

#: How often (seconds) the main loop polls for a closed window / pending
#: audit request when idle.
DEFAULT_POLL_INTERVAL = 0.5

#: Prefixed to the tab title while an interactive audit runs, so the
#: operator sees in the browser's own tab and title bar that it is busy.
BUSY_MARK = "\u23f3 "

#: Prefix the title and return the original; an empty title is left alone
#: (a prefix would hide a missing title from the 2.4.2 check).
_MARK_TITLE_JS = (
    "var t = document.title; if (!t) return null; "
    "document.title = arguments[0] + t; return t;"
)

#: Restore the title only if the page did not change it meanwhile.
_RESTORE_TITLE_JS = (
    "if (document.title === arguments[0] + arguments[1]) "
    "document.title = arguments[1];"
)

#: Signature of the per-page audit function the loop calls.
AuditFn = Callable[[Any, str], list[Finding]]

#: Single-file report renderings: format name → (filename, renderer). The
#: multi-file ``jira-tickets`` format is handled separately (it writes a
#: folder). See :func:`write_reports`.
_REPORT_FORMATS: dict[str, tuple[str, Callable[[Any], str]]] = {
    "html": ("report.html", reporter.render_html),
    "md": ("report.md", reporter.render_markdown),
    "txt": ("report.txt", reporter.render_text),
    "json": ("results.json", reporter.render_json),
}

#: The ``jira-tickets`` format — one JIRA-style Markdown ticket per issue
#: type, written into a ``jira/`` subfolder of the output directory.
JIRA_FORMAT = "jira-tickets"

#: Every format ``all`` expands to.
_ALL_FORMATS: tuple[str, ...] = (*_REPORT_FORMATS, JIRA_FORMAT)

#: Formats written when ``--format`` is not given.
DEFAULT_FORMATS: tuple[str, ...] = ("html",)

#: Accepted ``--format`` tokens (for the CLI's help / choices).
FORMAT_CHOICES: tuple[str, ...] = (*_REPORT_FORMATS, JIRA_FORMAT, "all")


def domain_slug(url: str) -> str:
    """Return a filesystem-safe folder name derived from ``url``'s host.

    The host (path and query dropped) is lowercased and any character
    outside ``[a-z0-9._-]`` is replaced with ``-``; an empty host falls
    back to ``"site"``. Used to give each audited domain its own
    subdirectory under the output directory (e.g. ``belibre.be`` →
    ``reports/belibre.be/``), so repeated runs never overwrite one another.
    """
    host = (urlparse(url).hostname or "").lower()
    slug = "".join(c if (c.isalnum() or c in "._-") else "-" for c in host).strip("-")
    return slug or "site"


def _report_prefix() -> str:
    """Return a per-run report-filename prefix, e.g. ``20260730085812_``.

    A local-time ``YYYYMMDDHHMMSS`` stamp (plus a trailing underscore) so each
    run's reports sit beside earlier runs' in the same domain folder instead
    of overwriting them. Impure: reads the wall clock.
    """
    return datetime.now().strftime("%Y%m%d%H%M%S") + "_"


def parse_formats(spec: str) -> tuple[str, ...]:
    """Parse a ``--format`` spec into report-format names.

    ``spec`` is comma-separated (e.g. ``"html"``, ``"html,json"``,
    ``"all"``); parsing is order-preserving and deduplicated. ``"all"``
    expands to every format. Raises :class:`ValueError` for an unknown
    token or an empty spec.
    """
    chosen: dict[str, None] = {}
    for token in (t.strip().lower() for t in spec.split(",") if t.strip()):
        if token == "all":
            for name in _ALL_FORMATS:
                chosen.setdefault(name, None)
        elif token in _REPORT_FORMATS or token == JIRA_FORMAT:
            chosen.setdefault(token, None)
        else:
            valid = ", ".join((*_REPORT_FORMATS, JIRA_FORMAT, "all"))
            raise ValueError(f"unknown format {token!r}; choose from {valid}")
    if not chosen:
        raise ValueError("no formats given")
    return tuple(chosen)


@dataclass(frozen=True)
class SessionResult:
    """Outcome of a completed audit session.

    ``audited_urls`` are the pages the operator marked (in first-seen
    order), ``findings`` the accumulated findings across them,
    ``output_dir`` where reports were written, and ``written`` maps each
    report basename to its path.
    """

    audited_urls: tuple[str, ...]
    findings: list[Finding]
    output_dir: Path
    written: dict[str, Path]


def audit_page(
    driver: Any,
    url: str,
    screenshot_dir: Path | str | None = None,
    *,
    lang: str = SOURCE_LANG,
) -> list[Finding]:
    """Run both audit engines against the driver's current page.

    Combines the axe-core audit (:mod:`.wcag.axe_runner`), the media
    presence checks (:mod:`.wcag.media`), the manual-review pointers
    (:mod:`.wcag.pointers`), the descriptive-text heuristics
    (:mod:`.wcag.content`), the keyboard/focus checks
    (:mod:`.wcag.keyboard_nav`), and the reflow check (:mod:`.wcag.reflow`)
    into one finding list, all labelled with ``url`` and worded in
    ``lang``. When
    ``screenshot_dir`` is given, captures an element-level PNG for each
    finding into it (:mod:`.wcag.screenshot`) while the page is still
    rendered. Impure: drives the live browser and, with ``screenshot_dir``,
    writes PNGs. The reflow check runs last because it momentarily resizes
    the viewport (and restores it), so it must not perturb the others.
    """
    findings = list(axe_runner.audit(driver, url, lang=lang))
    findings += media.check_media(driver, url, lang=lang)
    findings += pointers.check_pointers(driver, url, lang=lang)
    findings += content.run_all(driver, url, lang=lang)
    findings += keyboard_nav.run_all(driver, url, lang=lang)
    findings += reflow.check_reflow(driver, url, lang=lang)
    if screenshot_dir is not None:
        findings = screenshot.capture_findings(driver, findings, screenshot_dir)
    return findings


def capture_text_view(driver: Any, url: str) -> PageTextView | None:
    """Extract the page's linearized reading view, or ``None`` on failure.

    Thin resilient wrapper over :func:`.text_view.extract`: the reading
    view is a manual-review aid, so a page whose DOM walk cannot run (the
    context went away, the script was blocked) must not fail the audit —
    it simply yields no reading view for that page. Impure (reads the live
    DOM via one ``execute_script``).
    """
    try:
        return text_view.extract(driver, url)
    except WebDriverException:
        return None


def run_session(
    target_url: str,
    output_dir: Path | str,
    *,
    headless: bool = False,
    width: int | None = None,
    poll_interval: float = DEFAULT_POLL_INTERVAL,
    on_audit: Callable[[str, int], None] | None = None,
    on_error: Callable[[str, Exception], None] | None = None,
    on_start: Callable[[str], None] | None = None,
    hotkey: str = DEFAULT_HOTKEY,
    formats: tuple[str, ...] = DEFAULT_FORMATS,
    lang: str = SOURCE_LANG,
) -> SessionResult:
    """Drive a full interactive audit session and write the reports.

    Opens Firefox on ``target_url``, installs the audit ``hotkey`` (default
    :data:`~.capture.hotkey.DEFAULT_HOTKEY`), and audits the live page on
    each press, saving a PNG of every flagged element to
    ``<output_dir>/screenshots/`` as evidence. ``on_start`` is called with
    the URL when an audit begins; while it runs the tab title carries
    :data:`BUSY_MARK`, removed when the audit ends. ``on_audit`` is called after
    each audit with the URL and finding count (the CLI uses it to confirm
    each press). An audit that fails is skipped and reported through
    ``on_error`` with the URL and exception, and the session continues.
    Blocks until the operator closes the window (or presses Ctrl+C), then writes
    the reports to ``output_dir`` and returns a :class:`SessionResult`.
    ``headless`` runs without a visible window (a real desktop is still
    recommended for accurate focus behaviour). ``width``, if given, resizes
    the window to that pixel width for auditing a responsive/mobile layout.
    ``lang`` is the language of the findings and reports.

    Reports are written into a per-domain subdirectory of ``output_dir``
    (named after the starting URL's host, e.g. ``reports/belibre.be/``) with
    a ``YYYYMMDDHHMMSS_`` timestamp prefix on each filename, so repeated audits
    of the same site accumulate side by side instead of overwriting.
    ``SessionResult.output_dir`` is that subdirectory.
    """
    site_dir = Path(output_dir) / domain_slug(target_url)
    findings: list[Finding] = []
    audited_urls: list[str] = []
    screenshot_dir = site_dir / SCREENSHOT_DIRNAME
    text_views: list[PageTextView] = []
    seen_view_urls: set[str] = set()

    def _audit(d: Any, u: str) -> list[Finding]:
        if on_start is not None:
            on_start(u)
        with _busy_title(d):
            page_findings = audit_page(d, u, screenshot_dir, lang=lang)
        if u and u not in seen_view_urls:
            seen_view_urls.add(u)
            view = capture_text_view(d, u)
            if view is not None:
                text_views.append(view)
        return page_findings

    with launch_driver(headless=headless, width=width, lang=lang) as launched:
        driver = launched.driver
        watcher = HotkeyWatcher(driver, hotkey=hotkey)
        driver.get(target_url)
        findings, audited_urls = _run_audit_loop(
            driver,
            poll_interval=poll_interval,
            audit_fn=_audit,
            poll_fn=watcher.poll,
            on_audit=on_audit,
            on_error=on_error,
        )

    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    written = write_reports(
        site_dir,
        findings,
        audited_urls,
        generated_at=generated_at,
        formats=formats,
        text_views=text_views,
        filename_prefix=_report_prefix(),
        lang=lang,
    )
    return SessionResult(
        audited_urls=tuple(audited_urls),
        findings=findings,
        output_dir=site_dir,
        written=written,
    )


def run_once(
    target_url: str,
    output_dir: Path | str,
    *,
    headless: bool = False,
    width: int | None = None,
    formats: tuple[str, ...] = DEFAULT_FORMATS,
    lang: str = SOURCE_LANG,
) -> SessionResult:
    """Audit a single page non-interactively and write the reports.

    Opens Firefox on ``target_url``, waits for the page to settle (so a
    client-side redirect cannot leave axe-core injected into a discarded
    document — see :func:`wait_until_settled`), audits that one rendered
    page, writes the reports (``formats``) to ``output_dir``, and returns a
    :class:`SessionResult`. Unlike :func:`run_session` there is no audit
    hotkey and no window-close wait — it audits once and exits, which also
    handles pages that redirect or vanish too fast to press the hotkey by
    hand. ``headless`` runs without a visible window; ``width``, if given,
    resizes the window to that pixel width for a responsive/mobile layout.
    ``lang`` is the language of the findings and reports.

    ``SessionResult.audited_urls`` holds the single URL the page settled
    on; when that differs from ``target_url`` a redirect occurred.

    Reports are written into a per-domain subdirectory of ``output_dir``
    (named after ``target_url``'s host, e.g. ``reports/belibre.be/``) with a
    ``YYYYMMDDHHMMSS_`` timestamp prefix on each filename, so repeated audits
    accumulate side by side. ``SessionResult.output_dir`` is that
    subdirectory.
    """
    site_dir = Path(output_dir) / domain_slug(target_url)
    screenshot_dir = site_dir / SCREENSHOT_DIRNAME
    with launch_driver(headless=headless, width=width, lang=lang) as launched:
        driver = launched.driver
        driver.get(target_url)
        audited_url = wait_until_settled(driver)
        findings = audit_page(driver, audited_url, screenshot_dir, lang=lang)
        view = capture_text_view(driver, audited_url)

    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    written = write_reports(
        site_dir,
        findings,
        [audited_url],
        generated_at=generated_at,
        formats=formats,
        text_views=[view] if view is not None else [],
        filename_prefix=_report_prefix(),
        lang=lang,
    )
    return SessionResult(
        audited_urls=(audited_url,),
        findings=findings,
        output_dir=site_dir,
        written=written,
    )


def wait_until_settled(
    driver: Any,
    *,
    timeout: float = 15.0,
    quiet: float = 1.5,
    poll: float = 0.25,
) -> str:
    """Block until the page stops navigating and has finished loading.

    A client-side redirect (e.g. language detection) can replace the
    document shortly after ``driver.get`` returns; auditing before that
    settles injects axe-core into a doomed document and ``axe.run`` then
    fails with "axe is not defined". This polls ``driver.current_url`` and
    ``document.readyState`` and returns once the URL has held steady for
    ``quiet`` seconds while ``readyState`` is ``"complete"``, or once
    ``timeout`` seconds elapse (whichever comes first). Returns the URL the
    page settled on — callers treat that as the audited URL, since a
    redirect means it differs from the one requested.
    """
    start = time.monotonic()
    last_url: str | None = None
    stable_since = start
    while True:
        now = time.monotonic()
        try:
            url = driver.current_url
            ready = driver.execute_script(
                "return document.readyState === 'complete';"
            )
        except WebDriverException:
            # Mid-navigation: the context is momentarily unavailable. Treat
            # it as not-yet-settled and keep waiting.
            url, ready = None, False
            last_url = None
        if url is not None:
            if url != last_url:
                last_url, stable_since = url, now
            elif ready and now - stable_since >= quiet:
                return url
        if now - start >= timeout:
            return last_url if last_url is not None else _safe_current_url(driver)
        time.sleep(poll)


def _run_audit_loop(
    driver: Any,
    *,
    poll_interval: float,
    audit_fn: AuditFn,
    poll_fn: Callable[[], int],
    on_audit: Callable[[str, int], None] | None = None,
    on_error: Callable[[str, Exception], None] | None = None,
) -> tuple[list[Finding], list[str]]:
    """Audit whenever the hotkey poll reports presses, until the window closes.

    Runs entirely on the main thread. Each tick calls ``poll_fn`` (which
    installs the in-page hotkey listener if needed and returns the number
    of presses since the last poll); a non-zero result triggers one audit
    of the current page via ``audit_fn``, records the URL once, and calls
    ``on_audit`` with the URL and finding count so the caller can give the
    operator live feedback. An audit that raises is skipped — that page
    contributes nothing — and ``on_error`` is called with the URL and the
    exception; the session continues. Ctrl+C (``KeyboardInterrupt``) ends
    the loop like closing the window. Either way the earlier pages'
    findings are kept. Returns the accumulated findings and the
    first-seen-ordered audited URLs.
    """
    findings: list[Finding] = []
    audited_urls: list[str] = []
    try:
        while _window_open(driver):
            if not poll_fn():
                time.sleep(poll_interval)
                continue
            url = _safe_current_url(driver)
            try:
                new_findings = audit_fn(driver, url)
            except Exception as exc:  # noqa: BLE001 - one page must not lose the session
                if on_error is not None:
                    on_error(url, exc)
                continue
            findings.extend(new_findings)
            if url and url not in audited_urls:
                audited_urls.append(url)
            if on_audit is not None:
                on_audit(url, len(new_findings))
    except KeyboardInterrupt:
        pass
    return findings, audited_urls


def write_reports(
    output_dir: Path | str,
    findings: list[Finding],
    urls: list[str],
    *,
    generated_at: str | None = None,
    formats: tuple[str, ...] = DEFAULT_FORMATS,
    title: str | None = None,
    text_views: Sequence[PageTextView] = (),
    filename_prefix: str = "",
    lang: str = SOURCE_LANG,
) -> dict[str, Path]:
    """Render and write the selected report ``formats`` to ``output_dir``.

    ``formats`` selects which findings report to write — any of ``html``,
    ``md``, ``txt``, ``json`` (each one file), and ``jira-tickets`` (one
    JIRA-style Markdown ticket per issue type, written into a ``jira/``
    subfolder). ``title`` is an optional site label shown in the report
    heading (e.g. a municipality name from a 2-column list). The
    manual-review checklist (``manual-checklist.md``) is always written —
    it is the essential human-review artifact, not an alternate rendering
    of the findings. ``text_views`` (the per-page linearized reading views,
    see :mod:`.wcag.text_view`) are embedded into every written report as a
    *Reading view* section. ``filename_prefix`` is prepended to every
    written basename (the report files, the ``jira/`` folder, and the
    checklist) — e.g. ``"20260730085812_"`` — so successive runs into the same
    directory are kept side by side rather than overwriting each other;
    the default empty prefix keeps the plain names. Screenshot links are
    unaffected: they are relative to the report's own directory. ``lang``
    is the language every report and the checklist are written in. Creates
    ``output_dir`` if needed and returns a name→path map. Pure output seam
    — no driver, no network.
    """
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    document = reporter.build_report(
        findings,
        urls=urls,
        generated_at=generated_at,
        title=title,
        text_views=text_views,
        lang=lang,
    )
    written: dict[str, Path] = {}

    for fmt in formats:
        if fmt == JIRA_FORMAT:
            tickets = reporter.render_jira_tickets(document)
            if tickets:
                jira_dirname = f"{filename_prefix}jira"
                jira_dir = out / jira_dirname
                jira_dir.mkdir(parents=True, exist_ok=True)
                for name, text in tickets.items():
                    path = jira_dir / name
                    path.write_text(text, encoding="utf-8")
                    written[f"{jira_dirname}/{name}"] = path
        else:
            filename, render = _REPORT_FORMATS[fmt]
            out_name = f"{filename_prefix}{filename}"
            path = out / out_name
            path.write_text(render(document), encoding="utf-8")
            written[out_name] = path

    checklist = manual_checklist.build_checklist(
        urls, generated_at=generated_at, lang=lang
    )
    checklist_name = f"{filename_prefix}manual-checklist.md"
    checklist_path = out / checklist_name
    checklist_path.write_text(
        manual_checklist.render_markdown(checklist), encoding="utf-8"
    )
    written[checklist_name] = checklist_path
    return written


@contextmanager
def _busy_title(driver: Any) -> Iterator[None]:
    """Show :data:`BUSY_MARK` in the tab title for the duration of the block.

    Side effect: changes ``document.title`` of the live page and restores
    it afterwards. Failures (page navigating, script blocked) are ignored:
    the marker is a convenience and must never break an audit.
    """
    original = None
    with suppress(Exception):
        original = driver.execute_script(_MARK_TITLE_JS, BUSY_MARK)
    try:
        yield
    finally:
        if original is not None:
            with suppress(Exception):
                driver.execute_script(_RESTORE_TITLE_JS, BUSY_MARK, original)


def _window_open(driver: Any) -> bool:
    """Return True while the browser window is still open."""
    try:
        return bool(driver.window_handles)
    except WebDriverException:
        return False


def _safe_current_url(driver: Any) -> str:
    """Return the driver's current URL, or '' if it cannot be read."""
    try:
        return driver.current_url or ""
    except WebDriverException:
        return ""


__all__ = [
    "DEFAULT_FORMATS",
    "DEFAULT_POLL_INTERVAL",
    "FORMAT_CHOICES",
    "SCREENSHOT_DIRNAME",
    "SessionResult",
    "audit_page",
    "capture_text_view",
    "domain_slug",
    "parse_formats",
    "run_once",
    "run_session",
    "wait_until_settled",
    "write_reports",
]
