"""Terminal layout for Network Explorer.

The palette is shared with the local console: steel for structure, amber for
warnings, red for high findings. Color is omitted when the caller disables it.
"""

import os
import shutil
import sys
from datetime import datetime


class Palette:
    def __init__(self, enabled: bool):
        self.enabled = enabled
        self.RESET = "\x1b[0m" if enabled else ""
        self.HEADER = "\x1b[38;5;45m" if enabled else ""
        self.OK = "\x1b[38;5;40m" if enabled else ""
        self.WARN = "\x1b[38;5;214m" if enabled else ""
        self.BAD = "\x1b[38;5;196m" if enabled else ""
        self.MUTED = "\x1b[38;5;245m" if enabled else ""
        self.HIGHLIGHT = "\x1b[38;5;226m" if enabled else ""
        self.ADDED = "\x1b[38;5;78m" if enabled else ""
        self.CHANGED = "\x1b[38;5;220m" if enabled else ""

    def severity(self, level: str) -> str:
        name = str(level or "").lower()
        if name == "high":
            return self.BAD
        if name in {"medium", "low", "warn"}:
            return self.WARN
        if name == "ok":
            return self.OK
        return self.MUTED


def width() -> int:
    return max(72, min(120, shutil.get_terminal_size((100, 24)).columns))


def clip(text, size: int) -> str:
    clean = " ".join(str(text if text is not None else "").split())
    if len(clean) <= size:
        return clean
    if size <= 1:
        return clean[:size]
    return clean[: size - 1] + "…"


def wrap_text(text, size: int) -> list:
    """Wrap on spaces so a full sentence stays readable in the terminal."""
    clean = " ".join(str(text if text is not None else "").split())
    if not clean:
        return []
    size = max(20, size)
    lines = []
    current = ""
    for word in clean.split(" "):
        if len(word) > size:
            if current:
                lines.append(current)
                current = ""
            while len(word) > size:
                lines.append(word[:size])
                word = word[size:]
            current = word
            continue
        candidate = word if not current else f"{current} {word}"
        if len(candidate) <= size:
            current = candidate
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines


EXPOSURE_PLAIN = {
    "local": "this computer only",
    "all": "any address",
    "lan": "this network",
}

REACH_PLAIN = {
    "allowed": "firewall allows it",
    "no-allow-rule": "no allow rule",
    "local": "only this computer",
    "not-enforcing": "firewall is off",
    "mixed": "allow and block both match",
    "unknown": "could not tell",
}


def plain_label(table: dict, value, default: str = "") -> str:
    key = str(value or "").strip()
    if not key:
        return default
    return table.get(key, key)


def field(label: str, value, palette: Palette, paint: str = "") -> str:
    text = "" if value is None else str(value)
    color = paint or ""
    end = palette.RESET if paint else ""
    return (
        f"  {palette.HEADER}▐{palette.RESET}  "
        f"{palette.MUTED}{str(label):<8}{palette.RESET}  "
        f"{color}{text}{end}"
    )


def rule(title: str, palette: Palette, stamp: str = "") -> str:
    label = str(title or "").upper()
    span = max(28, width() - 4)
    clock = str(stamp or "")
    if clock:
        gap = max(2, span - len(label) - len(clock))
        head = f"  {palette.HEADER}{label}{palette.RESET}{' ' * gap}{palette.MUTED}{clock}{palette.RESET}"
    else:
        head = f"  {palette.HEADER}{label}{palette.RESET}"
    return f"\n{head}\n  {palette.HEADER}{'─' * span}{palette.RESET}"


def banner(version: str, palette: Palette) -> str:
    inner = max(46, min(68, width() - 6))
    brand = "NEX"
    name = "NETWORK EXPLORER"
    left = f"{brand}   {name}"
    right = str(version)
    gap = max(1, inner - 2 - len(left) - len(right))
    tag = "local assessment  ·  safe profile"
    tag_pad = max(0, inner - 2 - len(tag))
    return "\n".join(
        [
            "",
            f"  {palette.HEADER}┌{'─' * inner}┐{palette.RESET}",
            (
                f"  {palette.HEADER}│{palette.RESET} "
                f"{palette.HEADER}{brand}{palette.RESET}   {name}"
                f"{' ' * gap}{palette.HIGHLIGHT}{right}{palette.RESET} "
                f"{palette.HEADER}│{palette.RESET}"
            ),
            (
                f"  {palette.HEADER}│{palette.RESET} "
                f"{palette.MUTED}{tag}{palette.RESET}{' ' * tag_pad} "
                f"{palette.HEADER}│{palette.RESET}"
            ),
            f"  {palette.HEADER}└{'─' * inner}┘{palette.RESET}",
            "",
        ]
    )


def table(headers: list, rows: list, palette: Palette) -> str:
    if not rows:
        return f"  {palette.MUTED}No data.{palette.RESET}"
    normalized = []
    for row in rows:
        cells = ["" if cell is None else str(cell) for cell in row]
        if len(cells) < len(headers):
            cells.extend([""] * (len(headers) - len(cells)))
        normalized.append(cells[: len(headers)])
    available = width() - 4
    natural = [len(str(header)) for header in headers]
    for row in normalized:
        for index, cell in enumerate(row):
            natural[index] = max(natural[index], min(len(cell), 48))
    total = sum(natural) + 3 * (len(headers) - 1)
    if total > available and total:
        scale = available / total
        natural = [max(6, int(size * scale)) for size in natural]
    lines = []
    head = "   ".join(clip(header, natural[index]).upper().ljust(natural[index]) for index, header in enumerate(headers))
    lines.append(f"  {palette.MUTED}  {head}{palette.RESET}")
    lines.append(f"  {palette.HEADER}{'─' * min(available, len(head) + 2)}{palette.RESET}")
    for row in normalized:
        rendered = "   ".join(
            _paint_token(clip(cell, natural[index]).ljust(natural[index]), palette)
            for index, cell in enumerate(row)
        )
        lines.append(f"  {palette.HEADER}│{palette.RESET} {rendered}")
    return "\n".join(lines)


_TOKEN_TONE = {
    "allowed": "bad",
    "firewall allows it": "bad",
    "mixed": "warn",
    "allow and block both match": "warn",
    "not-enforcing": "warn",
    "firewall is off": "warn",
    "unknown": "warn",
    "could not tell": "warn",
    "any address": "warn",
    "this network": "warn",
    "no-allow-rule": "ok",
    "no allow rule": "ok",
    "local": "ok",
    "this computer only": "ok",
    "only this computer": "ok",
}


def _paint_token(cell: str, palette: Palette) -> str:
    kind = _TOKEN_TONE.get(cell.strip().lower())
    if not kind or not palette.enabled:
        return cell
    color = {"bad": palette.BAD, "warn": palette.WARN, "ok": palette.OK}[kind]
    return f"{color}{cell}{palette.RESET}"


def findings_block(findings: list, palette: Palette) -> str:
    rows = [item for item in findings or [] if isinstance(item, dict)]
    if not rows:
        return f"  {palette.MUTED}No findings.{palette.RESET}"
    attention = sum(
        1 for item in rows if item.get("severity") in {"high", "medium"} and not item.get("suppressed")
    )
    notes = len(rows) - attention
    if attention and notes:
        note_word = "note is" if notes == 1 else "notes are"
        summary = f"{attention} to look at. {notes} {note_word} only a record for the next comparison."
        summary_paint = palette.WARN
    elif attention:
        summary = f"{attention} to look at."
        summary_paint = palette.WARN
    else:
        note_word = "note is" if notes == 1 else "notes are"
        summary = f"Nothing to change. {notes} {note_word} saved for the next comparison."
        summary_paint = palette.OK
    lines = [f"  {summary_paint}{summary}{palette.RESET}"]
    for finding in rows:
        severity = str(finding.get("severity") or "info")
        paint = palette.severity(severity)
        ident = clip(finding.get("id") or "", 22).ljust(22)
        title = finding.get("title") or "Finding"
        if finding.get("suppressed"):
            title += "  (suppressed)"
        lines.append(
            f"  {paint}▌{palette.RESET} {paint}{severity.upper():<6}{palette.RESET}  "
            f"{palette.HEADER}{ident}{palette.RESET}  {title}"
        )
        if finding.get("detail"):
            for line in wrap_text(finding["detail"], width() - 14):
                lines.append(f"           {palette.MUTED}{line}{palette.RESET}")
        if finding.get("action") and not finding.get("suppressed"):
            action_lines = wrap_text(finding["action"], width() - 22)
            if action_lines:
                lines.append(f"           {palette.HIGHLIGHT}Do this: {action_lines[0]}{palette.RESET}")
                for extra in action_lines[1:]:
                    lines.append(f"           {palette.HIGHLIGHT}         {extra}{palette.RESET}")
        if finding.get("suppression_reason"):
            lines.append(
                f"           {palette.MUTED}Suppressed: {clip(finding['suppression_reason'], width() - 26)}{palette.RESET}"
            )
        elif finding.get("evidence"):
            lines.append(f"           {palette.MUTED}{clip(finding['evidence'], width() - 14)}{palette.RESET}")
    return "\n".join(lines)


def _match_rows(items: list, palette: Palette, limit: int = 8) -> list:
    lines = []
    shown = items[:limit]
    for item in shown:
        if not isinstance(item, dict):
            continue
        severity = str(item.get("severity") or "")
        paint = palette.severity(severity)
        lines.append(
            f"  {paint}▌{palette.RESET} {paint}{severity.upper():<6}{palette.RESET}  "
            f"{palette.HEADER}{clip(item.get('id') or '', 22)}{palette.RESET}  "
            f"{clip(item.get('title') or '', 64)}"
        )
    if len(items) > limit:
        lines.append(f"    {palette.MUTED}+{len(items) - limit} more{palette.RESET}")
    return lines


def match_block(changes: dict, palette: Palette, *, label: str = "") -> str:
    changes = changes or {}
    added = changes.get("added") or []
    changed = changes.get("changed") or []
    resolved = changes.get("resolved") or []
    unchanged = changes.get("unchanged") or []
    unchanged_count = unchanged if isinstance(unchanged, int) else len(unchanged)
    against = f"  {palette.MUTED}against {label}{palette.RESET}" if label else ""
    lines = [
        f"  {palette.ADDED}ADDED {len(added):>3}{palette.RESET}    "
        f"{palette.CHANGED}CHANGED {len(changed):>3}{palette.RESET}    "
        f"{palette.MUTED}RESOLVED {len(resolved):>3}{palette.RESET}    "
        f"{palette.MUTED}UNCHANGED {unchanged_count:>3}{palette.RESET}{against}"
    ]
    if not added and not changed and not resolved:
        lines.append(f"  {palette.OK}▌{palette.RESET}  {palette.OK}No change since the previous case.{palette.RESET}")
        return "\n".join(lines)
    if added:
        lines.append(f"\n  {palette.ADDED}▌ ADDED{palette.RESET}")
        lines.extend(_match_rows(added, palette))
    if changed:
        lines.append(f"\n  {palette.CHANGED}▌ CHANGED{palette.RESET}")
        rendered = []
        for item in changed:
            before = item.get("before") or {}
            after = item.get("after") or {}
            rendered.append(
                {
                    "severity": after.get("severity") or "",
                    "id": after.get("id") or "",
                    "title": f"{before.get('severity') or '?'} -> {after.get('severity') or '?'}  {after.get('title') or ''}",
                }
            )
        lines.extend(_match_rows(rendered, palette))
    if resolved:
        lines.append(f"\n  {palette.MUTED}▌ RESOLVED{palette.RESET}")
        lines.extend(_match_rows(resolved, palette))
    return "\n".join(lines)


def stamp() -> str:
    return datetime.now().strftime("%H:%M:%S")


def _select_inner() -> int:
    return max(36, min(56, width() - 6))


def render_select(title: str, options: list, selected: int, palette: Palette) -> str:
    """Draw a single-choice box. The selected row is filled and reversed."""
    inner = _select_inner()
    label = f" {str(title or 'Choose').upper()} "
    top = f"  {palette.HEADER}┌{label}{'─' * max(0, inner - len(label))}┐{palette.RESET}"
    bottom = f"  {palette.HEADER}└{'─' * inner}┘{palette.RESET}"

    def row(text: str, *, reverse: bool = False, muted: bool = False) -> str:
        shown = text[: inner - 2].ljust(inner - 2)
        if reverse and palette.enabled:
            body = f"\x1b[7m{shown}\x1b[27m"
        elif muted and palette.enabled:
            body = f"{palette.MUTED}{shown}{palette.RESET}"
        else:
            body = shown
        return f"  {palette.HEADER}│{palette.RESET} {body} {palette.HEADER}│{palette.RESET}"

    lines = [top, row("")]
    for index, option in enumerate(options):
        name = option[1]
        note = option[2] if len(option) > 2 and option[2] else ""
        mark = "[x]" if index == selected else "[ ]"
        extra = f"   {note}" if note else ""
        lines.append(row(f" {mark}  {name}{extra}", reverse=index == selected))
    lines.append(row(""))
    lines.append(row(" ↑↓ move     enter confirm", muted=True))
    lines.append(bottom)
    return "\n".join(lines)


def read_key() -> str:
    """Read one navigation key. Returns up, down, enter, esc, a digit, or ''."""
    if os.name == "nt":
        import msvcrt

        ch = msvcrt.getwch()
        if ch in ("\x00", "\xe0"):
            return {"H": "up", "P": "down"}.get(msvcrt.getwch(), "")
        if ch == "\x1b":
            seq = ""
            while msvcrt.kbhit() and len(seq) < 3:
                seq += msvcrt.getwch()
            if seq in {"[A", "OA"}:
                return "up"
            if seq in {"[B", "OB"}:
                return "down"
            return "esc"
        if ch in ("\r", "\n"):
            return "enter"
        if ch == "\x03":
            return "esc"
        return ch.lower()

    import select
    import termios
    import tty

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        ch = sys.stdin.read(1)
        if not ch or ch == "\x03":
            return "esc"
        if ch == "\x1b":
            seq = ""
            while select.select([fd], [], [], 0.02)[0] and len(seq) < 3:
                seq += sys.stdin.read(1)
            if seq in {"[A", "OA"}:
                return "up"
            if seq in {"[B", "OB"}:
                return "down"
            return "esc"
        if ch in ("\r", "\n"):
            return "enter"
        return ch.lower()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def select_option(title: str, options: list, palette: Palette, reader=None):
    """Move with the arrow keys and return the chosen value. Esc returns None."""
    if not options:
        return None
    read = reader or read_key
    index = 0
    previous = 0
    sys.stdout.write("\x1b[?25l")
    try:
        while True:
            block = render_select(title, options, index, palette)
            lines = block.count("\n") + 1
            if previous:
                sys.stdout.write(f"\x1b[{previous}A\x1b[J")
            sys.stdout.write(block + "\n")
            sys.stdout.flush()
            previous = lines
            try:
                key = read()
            except KeyboardInterrupt:
                return None
            if key in {"up", "k"}:
                index = (index - 1) % len(options)
            elif key in {"down", "j"}:
                index = (index + 1) % len(options)
            elif key == "enter":
                return options[index][0]
            elif key == "esc":
                return None
            elif isinstance(key, str) and len(key) == 1 and key.isdigit():
                pick = int(key) - 1
                if 0 <= pick < len(options):
                    return options[pick][0]
    finally:
        sys.stdout.write("\x1b[?25h")
        sys.stdout.flush()
