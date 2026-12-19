"""Key path functions."""

from dfwinreg import definitions

# Cached key path separator to avoid repeated module lookups in hot paths.
_KEY_PATH_SEPARATOR = definitions.KEY_PATH_SEPARATOR

# Successive key path separators used to detect unnormalized paths.
_DOUBLE_KEY_PATH_SEPARATOR = _KEY_PATH_SEPARATOR * 2

# Leading separator before an HKEY_ root key name, which needs to be stripped.
_LEADING_HKEY_PREFIX = "".join((_KEY_PATH_SEPARATOR, "HKEY_"))


def AppendKeyPathSegment(parent_path, name):
    """Appends a name to a key path.

    This is equivalent to JoinKeyPath([parent_path, name]) but uses a single
    concatenation when the parent path and name are already normalized.

    Args:
      parent_path (str): parent key path.
      name (str): name of the key path segment, which can contain path
          separators.

    Returns:
      str: key path, which has a leading path separator unless the first path
          segment starts with HKEY_.
    """
    if (
        _DOUBLE_KEY_PATH_SEPARATOR in parent_path
        or parent_path.endswith(_KEY_PATH_SEPARATOR)
        or _DOUBLE_KEY_PATH_SEPARATOR in name
        or name.endswith(_KEY_PATH_SEPARATOR)
    ):
        return JoinKeyPath([parent_path, name])

    if name.startswith(_KEY_PATH_SEPARATOR):
        name = name[1:]

    if not parent_path:
        if name.startswith("HKEY_"):
            return name
        return "".join((_KEY_PATH_SEPARATOR, name))

    if parent_path.startswith(_KEY_PATH_SEPARATOR):
        if parent_path.startswith(_LEADING_HKEY_PREFIX):
            parent_path = parent_path[1:]
    elif not parent_path.startswith("HKEY_"):
        parent_path = "".join((_KEY_PATH_SEPARATOR, parent_path))

    if not name:
        return parent_path
    return _KEY_PATH_SEPARATOR.join((parent_path, name))


def AppendPathSegment(parent_path, name):
    """Appends a name to a path, without a leading root separator.

    This is equivalent to JoinPathSegments([parent_path, name]) but uses a
    single concatenation when the parent path and name are already normalized.

    Args:
      parent_path (str): parent path.
      name (str): name of the path segment, which can contain path separators.

    Returns:
      str: path.
    """
    if (
        _DOUBLE_KEY_PATH_SEPARATOR in parent_path
        or parent_path.endswith(_KEY_PATH_SEPARATOR)
        or _DOUBLE_KEY_PATH_SEPARATOR in name
        or name.endswith(_KEY_PATH_SEPARATOR)
    ):
        return JoinPathSegments([parent_path, name])

    if parent_path.startswith(_KEY_PATH_SEPARATOR):
        parent_path = parent_path[1:]
    if name.startswith(_KEY_PATH_SEPARATOR):
        name = name[1:]
    if not parent_path:
        return name
    if not name:
        return parent_path
    return _KEY_PATH_SEPARATOR.join((parent_path, name))


def JoinKeyPath(path_segments):
    """Joins the path segments into key path.

    Args:
      path_segments (list[str]): Windows Registry key path segments.

    Returns:
      str: key path.
    """
    key_path = JoinPathSegments(path_segments)
    if not key_path.startswith("HKEY_"):
        key_path = "".join([definitions.KEY_PATH_SEPARATOR, key_path])
    return key_path


def JoinPathSegments(path_segments):
    """Joins the path segments into a path without a leading root separator.

    Args:
      path_segments (list[str]): Windows Registry key path segments.

    Returns:
      str: path in which successive path separators are combined into one.
    """
    # This is an optimized way to combine the path segments into a single path
    # and combine multiple successive path separators to one.

    # Split all the path segments based on the path (segment) separator.
    path_segments = [
        segment.split(definitions.KEY_PATH_SEPARATOR) for segment in path_segments
    ]

    # Flatten the sublists into one list.
    path_segments = [element for sublist in path_segments for element in sublist]

    # Remove empty path segments.
    path_segments = filter(None, path_segments)

    return definitions.KEY_PATH_SEPARATOR.join(path_segments)


def SplitKeyPath(key_path, path_separator=definitions.KEY_PATH_SEPARATOR):
    """Splits the key path into path segments.

    Args:
      key_path (str): key path.
      path_separator (Optional[str]): path separator.

    Returns:
      list[str]: key path segments without the root path segment, which is an
          empty string.
    """
    # Split the path with the path separator and remove empty path segments.
    return list(filter(None, key_path.split(path_separator)))
