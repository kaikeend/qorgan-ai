import stat
from pathlib import Path, PureWindowsPath

LAB = Path(__file__).absolute().parent
AREAS = ("workspace", "manifest", "policies", "quarantine")


def _check_node(node):
    try:
        info = node.lstat()
    except FileNotFoundError:
        return
    if (stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or (stat.S_ISREG(info.st_mode) and info.st_nlink > 1)
            or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))):
        raise ValueError("Linked or special path")


def safe_resolve_lab_path(path, base_dir):
    base = Path(base_dir).absolute()
    p = Path(path)
    win = PureWindowsPath(path)
    if (".." in win.parts or ".." in base.parts or str(win).startswith("\\\\")
            or (win.anchor and not p.is_absolute())):
        raise ValueError("Unsafe path")
    rel = p.relative_to(base) if p.is_absolute() else p
    for part in rel.parts:
        if ":" in part or part.endswith((" ", ".")) or PureWindowsPath(part).is_reserved():
            raise ValueError("Unsafe path component")

    # Inspect every component before resolve() follows links, including the base.
    for node in reversed(base.parents):
        _check_node(node)
    _check_node(base)
    node = base
    for part in rel.parts:
        node /= part
        _check_node(node)
    resolved = node.resolve()
    resolved.relative_to(base.resolve())
    return resolved


def area(name):
    if name not in AREAS:
        raise ValueError("Unknown lab area")
    return safe_resolve_lab_path(name, LAB)


def init_lab():
    for name in AREAS:
        area(name).mkdir(exist_ok=True)


def _contents(folder, root):
    for child in folder.iterdir():
        item = safe_resolve_lab_path(child, root)
        if item.is_dir():
            yield from _contents(item, root)
        yield item


def reset_lab():
    """Clear only the four data directories. Stop lab writers before reset."""
    roots = [area(name) for name in AREAS]
    # Validate the complete tree before removing anything.
    items = [(root, p) for root in roots if root.exists() for p in _contents(root, root)]
    for root, item in items:
        path = safe_resolve_lab_path(item, root)
        if path.is_dir():
            path.rmdir()
        else:
            path.unlink()
    init_lab()
