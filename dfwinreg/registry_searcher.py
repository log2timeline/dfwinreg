"""A searcher to find keys and values within a Windows Registry."""

import re

from dfwinreg import decorators
from dfwinreg import glob2regex
from dfwinreg import interface
from dfwinreg import key_paths
from dfwinreg import virtual


class FindSpec:
    """Find specification."""

    def __init__(
        self, key_path=None, key_path_glob=None, key_path_regex=None, value_name=None
    ):
        """Initializes a find specification.

        Args:
          key_path (Optional[str|list[str]]): key path or key path segments,
              where None indicates no preference. The key path should be defined
              relative to the root of the Windows Registry. Note that the string
              will be split into segments based on the key path segment separator.
          key_path_glob (Optional[str|list[str]]): key path glob or key path glob
              segments, where None indicates no preference. The key path glob
              should be defined relative to the root of the Windows Registry. The
              default is None. Note that the string will be split into segments
              based on the key path segment separator.
          key_path_regex (Optional[str|list[str]]): key path regular expression or
              key path regular expression segments, where None indicates no
              preference. The key path regular expression should be defined
              relative to the root of the Windows Registry. The default is None.
              Note that the string will be split into segments based on the key
              path segment separator.
          value_name (Optional[str]): name of a value the key must contain, where
              None indicates no preference and an empty string represents the
              default (or nameless) value. The name is matched case insensitive.

        Raises:
          TypeError: if the key_path, key_path_glob, key_path_regex or value_name
              type is not supported.
          ValueError: if the key_path, key_path_glob or key_path_regex arguments
              are used at the same time.
        """
        key_path_arguments = [
            argument
            for argument in (key_path, key_path_glob, key_path_regex)
            if argument is not None
        ]

        if len(key_path_arguments) > 1:
            raise ValueError(
                (
                    "The key_path, key_path_glob and key_path_regex arguments cannot "
                    "be used at same time."
                )
            )

        if value_name is not None and not isinstance(value_name, str):
            value_name_type = type(value_name)
            raise TypeError(f"Unsupported value_name type: {value_name_type!s}.")

        super().__init__()
        self._is_regex = False
        self._key_path_segments = None
        self._number_of_key_path_segments = 0
        self._value_name = value_name

        if key_path is not None:
            if isinstance(key_path, str):
                self._key_path_segments = [
                    segment.upper() for segment in key_paths.SplitKeyPath(key_path)
                ]
            elif isinstance(key_path, list):
                self._key_path_segments = [segment.upper() for segment in key_path]
            else:
                key_path_type = type(key_path)
                raise TypeError(f"Unsupported key path type: {key_path_type!s}.")

        elif key_path_glob is not None:
            # The regular expression from glob2regex contains escaped forward
            # slashes "/", which needs to be undone.

            if isinstance(key_path_glob, str):
                key_path_regex = glob2regex.Glob2Regex(key_path_glob)
                key_path_regex = key_path_regex.replace("\\/", "/")

                # The backslash '\' is escaped within a regular expression.
                self._key_path_segments = key_paths.SplitKeyPath(
                    key_path_regex, path_separator="\\\\"
                )

            elif isinstance(key_path_glob, list):
                self._key_path_segments = []
                for key_path_segment in key_path_glob:
                    key_path_regex = glob2regex.Glob2Regex(key_path_segment)
                    key_path_regex = key_path_regex.replace("\\/", "/")

                    self._key_path_segments.append(key_path_regex)

            else:
                key_path_glob_type = type(key_path_glob)
                raise TypeError(
                    f"Unsupported key_path_glob type: {key_path_glob_type!s}."
                )

            self._is_regex = True

        elif key_path_regex is not None:
            if isinstance(key_path_regex, str):
                # The backslash '\' is escaped within a regular expression.
                self._key_path_segments = key_paths.SplitKeyPath(
                    key_path_regex, path_separator="\\\\"
                )
            elif isinstance(key_path_regex, list):
                self._key_path_segments = list(key_path_regex)
            else:
                key_path_regex_type = type(key_path_regex)
                raise TypeError(
                    f"Unsupported key_path_regex type: {key_path_regex_type!s}."
                )

            self._is_regex = True

        if self._key_path_segments is not None:
            self._number_of_key_path_segments = len(self._key_path_segments)

    def _CheckKeyPath(self, registry_key, search_depth):
        """Checks the key path find specification.

        Args:
          registry_key (WinRegistryKey): Windows Registry key.
          search_depth (int): number of key path segments to compare.

        Returns:
          bool: True if the Windows Registry key matches the find specification,
              False if not.
        """
        if self._key_path_segments is None:
            return False

        if search_depth < 0 or search_depth > self._number_of_key_path_segments:
            return False

        # Note that the root has no entry in the key path segments and
        # no name to match.
        if search_depth == 0:
            segment_name = ""
        else:
            segment_name = self._key_path_segments[search_depth - 1]

            if self._is_regex:
                if isinstance(segment_name, str):
                    # Allow '\n' to be matched by '.' and make '\w', '\W', '\b', '\B',
                    # '\d', '\D', '\s' and '\S' Unicode safe.
                    flags = re.DOTALL | re.IGNORECASE | re.UNICODE

                    try:
                        segment_name = re.compile(f"^{segment_name:s}$", flags=flags)
                    except re.error:
                        # TODO: set self._key_path_segments[search_depth - 1] to None ?
                        return False

                    self._key_path_segments[search_depth - 1] = segment_name

        if search_depth > 0:
            key_name = registry_key.path.rsplit("\\", maxsplit=1)[-1]
            if self._is_regex:
                # pylint: disable=no-member
                if not segment_name.match(key_name):
                    return False

            elif segment_name != key_name.upper():
                return False

        return True

    def _CompareWithKeyPathSegment(self, key_path_segment, segment_index):
        """Compares a key path segment against a find specification.

        Args:
          key_path_segment (str): key path segment.
          segment_index (int): index of the key path segment to compare against,
              where 0 represents the root segment.

        Returns:
          bool: True if the key path segment of the Windows Registry key matches
              that of the find specification, False if not or if the find
              specification has no key path defined.
        """
        if (
            self._key_path_segments is None
            or segment_index < 0
            or segment_index >= self._number_of_key_path_segments
        ):
            return False

        segment_name = self._key_path_segments[segment_index]

        if self._is_regex:
            if isinstance(segment_name, str):
                # Allow '\n' to be matched by '.' and make '\w', '\W', '\b', '\B',
                # '\d', '\D', '\s' and '\S' Unicode safe.
                flags = re.DOTALL | re.UNICODE | re.IGNORECASE

                try:
                    segment_name = re.compile(f"^{segment_name:s}$", flags=flags)
                except re.error:
                    # TODO: set self._key_path_segments[segment_index] to None ?
                    return False

                self._key_path_segments[segment_index] = segment_name

            result = bool(
                segment_name.match(key_path_segment)
            )  # pylint: disable=no-member
            return result

        return segment_name == key_path_segment.upper()

    def _GetKeyName(self, registry_key):
        """Retrieves the name of a key as it appears in its key path.

        Args:
          registry_key (WinRegistryKey): Windows Registry key.

        Returns:
          str: last segment of the key path of the Windows Registry key.
        """
        # The name of the key cannot be used since the root key of a Windows
        # Registry file stores an internal name, such as "CsiTool-CreateHive-{...}",
        # instead of the name of the key it is mapped onto. The last segment is
        # determined from the key path prefix and relative key path to prevent
        # building the key path.
        key_path = (getattr(registry_key, "_relative_key_path", None) or "").rstrip(
            "\\"
        )
        if not key_path:
            key_path = (getattr(registry_key, "_key_path_prefix", None) or "").rstrip(
                "\\"
            )
        if not key_path:
            key_path = registry_key.path

        return key_path.rsplit("\\", maxsplit=1)[-1]

    def AtLastKeyPathSegment(self, segment_index):
        """Determines if a key path segment is the last one or greater.

        Args:
          segment_index (int): index of the key path segment.

        Returns:
          bool: True if at maximum depth, False if not.
        """
        return bool(
            self._key_path_segments is not None
            and (segment_index + 1) >= self._number_of_key_path_segments
        )

    @decorators.deprecated
    def AtMaximumDepth(self, search_depth):
        """Determines if the find specification is at maximum depth.

        This method is deprecated use AtLastKeyPathSegment instead.

        Args:
          search_depth (int): number of key path segments to compare.

        Returns:
          bool: True if at maximum depth, False if not.
        """
        if self._key_path_segments is not None:
            if search_depth >= self._number_of_key_path_segments:
                return True

        return False

    def CompareKeyPath(self, registry_key):
        """Compares a Windows Registry key path against the find specification.

        Args:
          registry_key (WinRegistryKey): Windows Registry key.

        Returns:
          bool: True if the key path of the Windows Registry key matches that of
              the find specification, False if not or if the find specification
              has no key path defined.
        """
        key_path = getattr(registry_key, "path", None)
        if self._key_path_segments is None or key_path is None:
            return False

        key_path_segments = key_paths.SplitKeyPath(key_path)
        if len(key_path_segments) != self._number_of_key_path_segments:
            return False

        for segment_index, key_path_segment in enumerate(key_path_segments):
            if not self._CompareWithKeyPathSegment(key_path_segment, segment_index):
                return False

        return True

    def CompareNameWithKeyPathSegment(self, registry_key, segment_index):
        """Compares a Windows Registry key name against a key path segment.

        Args:
          registry_key (WinRegistryKey): Windows Registry key.
          segment_index (int): index of the key path segment to compare against,
              where 0 represents the root segment.

        Returns:
          bool: True if the key path segment of the Windows Registry key matches
              that of the find specification, False if not or if the find
              specification has no key path defined.
        """
        if self._key_path_segments is None:
            return False

        key_name = self._GetKeyName(registry_key)
        return self._CompareWithKeyPathSegment(key_name, segment_index)

    def CompareValueName(self, registry_key):
        """Compares the values of a Windows Registry key against the find specification.

        Args:
          registry_key (WinRegistryKey): Windows Registry key.

        Returns:
          bool: True if the find specification has no value name defined or if
              the Windows Registry key contains a value with that name, False if
              not.
        """
        if self._value_name is None:
            return True

        return registry_key.GetValueByName(self._value_name) is not None

    def HasKeyPath(self):
        """Determines if the find specification has a key path defined.

        Returns:
          bool: True if find specification has a key path defined, False if not.
        """
        return self._key_path_segments is not None

    def IsLastKeyPathSegment(self, segment_index):
        """Determines if a key path segment is the last one.

        Args:
          segment_index (int): index of the key path segment.

        Returns:
          bool: True if at maximum depth, False if not.
        """
        return bool(
            self._key_path_segments is not None
            and (segment_index + 1) == self._number_of_key_path_segments
        )

    @decorators.deprecated
    def Matches(self, registry_key, search_depth):
        """Determines if the Windows Registry key matches the find specification.

        This method is deprecated use CompareKeyPath or
        CompareNameWithKeyPathSegment instead.

        Args:
          registry_key (WinRegistryKey): Windows Registry key.
          search_depth (int): number of key path segments to compare.

        Returns:
          tuple: containing:

            bool: True if the Windows Registry key matches the find specification,
                False otherwise.
            bool: True if the key path matches, False if not or None if no key path
                specified.
        """
        if self._key_path_segments is None:
            key_path_match = None
        else:
            key_path_match = self._CheckKeyPath(registry_key, search_depth)
            if not key_path_match:
                return False, key_path_match

            if search_depth != self._number_of_key_path_segments:
                return False, key_path_match

        return True, key_path_match


class WinRegistrySearcher:
    """Searcher for key and values within a Windows Registry."""

    def __init__(self, win_registry):
        """Initializes a Windows Registry searcher.

        Args:
          win_registry (WinRegistry): Windows Registry.

        Raises:
          ValueError: when Windows Registry is not set.
        """
        if not win_registry:
            raise ValueError("Missing Windows Registry value.")

        super().__init__()
        self._found_registry_key = None
        self._win_registry = win_registry

    def _FindInKey(self, registry_key, find_specs, segment_index):
        """Searches for matching keys within the Windows Registry key.

        Args:
          registry_key (WinRegistryKey): Windows Registry key.
          find_specs (list[FindSpec]): find specifications.
          segment_index (int): index of the key path segment to compare.

        Yields:
          str: key path of a matching Windows Registry key.
        """
        # Note that the Windows Registry is traversed with an explicit stack instead
        # of recursive generators, which cost O(depth) per yielded key. Each stack
        # entry holds the subkey iterator, the find specifications and the key path
        # segment index to use for the subkeys.
        stack = []
        while True:
            sub_find_specs = []
            for find_spec in find_specs:
                has_key_path = find_spec.HasKeyPath()
                if has_key_path:
                    # Do a quick check to see if the current key path segment matches.
                    key_path_match = find_spec.CompareNameWithKeyPathSegment(
                        registry_key, segment_index
                    )
                    is_last_key_path_segment = find_spec.IsLastKeyPathSegment(
                        segment_index
                    )

                    if key_path_match and is_last_key_path_segment:
                        # Check if the full key path matches.
                        key_path_match = find_spec.CompareKeyPath(registry_key)
                else:
                    key_path_match = False
                    is_last_key_path_segment = False

                if not has_key_path or (key_path_match and is_last_key_path_segment):
                    # TODO: add support for CompareTraits.
                    if find_spec.CompareValueName(registry_key):
                        self._found_registry_key = registry_key
                        yield registry_key.path

                at_last_key_path_segment = find_spec.AtLastKeyPathSegment(segment_index)
                if (
                    not has_key_path or key_path_match
                ) and not at_last_key_path_segment:
                    sub_find_specs.append(find_spec)

            # Note that most keys are leaf keys, for which no subkey iterator is
            # needed.
            if sub_find_specs and registry_key.number_of_subkeys:
                if len(stack) >= interface.WinRegistryKey.MAXIMUM_RECURSION_DEPTH:
                    raise RecursionError("Maximum recursion depth exceeded.")

                stack.append(
                    (iter(registry_key.GetSubkeys()), sub_find_specs, segment_index + 1)
                )

            registry_key = None
            while stack:
                subkeys_iterator, find_specs, segment_index = stack[-1]
                try:
                    registry_key = next(subkeys_iterator)
                    break
                except StopIteration:
                    stack.pop()

            if registry_key is None:
                return

    def Find(self, find_specs=None):
        """Searches for matching keys within the Windows Registry.

        Args:
          find_specs (Optional[list[FindSpec]]): find specifications, where None
              will return all allocated Windows Registry keys.

        Yields:
          str: key path of a matching Windows Registry key.
        """
        if not find_specs:
            find_specs = [FindSpec()]

        root_registry_key = self._win_registry.GetRootKey()
        try:
            for sub_registry_key in root_registry_key.GetSubkeys():
                yield from self._FindInKey(sub_registry_key, find_specs, 0)
        finally:
            self._found_registry_key = None

    def GetKeyByPath(self, key_path):
        """Retrieves a Windows Registry key for a path specification.

        Note that a key path that was just yielded by Find is not looked up again,
        since a lookup by path scans the subkeys of every parent key.

        Args:
          key_path (str): key path.

        Returns:
          WinRegistryKey: Windows Registry key or None.
        """
        # Note that virtual keys are looked up since these are not necessarily
        # backed by a Windows Registry file.
        registry_key = self._found_registry_key
        if (
            registry_key is not None
            and not isinstance(registry_key, virtual.VirtualWinRegistryKey)
            and registry_key.path == key_path
        ):
            return registry_key

        return self._win_registry.GetKeyByPath(key_path)

    def SplitKeyPath(self, key_path):
        """Splits the key path into path segments.

        Args:
          key_path (str): key path.

        Returns:
          list[str]: key path segments without the root path segment, which is an
              empty string.
        """
        return self._win_registry.SplitKeyPath(key_path)
