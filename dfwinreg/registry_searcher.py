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
        self,
        key_path=None,
        key_path_glob=None,
        key_path_regex=None,
        value_name=None,
        value_name_glob=None,
        value_name_regex=None,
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
          value_name_glob (Optional[str]): glob pattern of a value name the key
              must contain, where None indicates no preference. The pattern is
              matched case insensitive.
          value_name_regex (Optional[str]): regular expression of a value name the
              key must contain, where None indicates no preference. The regular
              expression is matched case insensitive.

        Raises:
          TypeError: if the key_path, key_path_glob, key_path_regex, value_name,
              value_name_glob or value_name_regex type is not supported.
          ValueError: if the key_path, key_path_glob or key_path_regex arguments
              are used at the same time, or if the value_name, value_name_glob or
              value_name_regex arguments are used at the same time.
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

        super().__init__()
        self._is_regex = False
        self._is_value_name_regex = False
        self._key_path_segments = None
        self._number_of_key_path_segments = 0
        self._value_name = None
        self._value_name_regex = None

        self._InitializeValueName(value_name, value_name_glob, value_name_regex)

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

            # Note that the key path segments of a key path are already in upper
            # case and only regular expressions need to be compiled.
            if self._is_regex:
                self._key_path_segments = self._CompileKeyPathSegments()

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
            return True

        return self.CompareNameWithKeyPathSegment(registry_key, search_depth - 1)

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
            if segment_name is None:
                return False

            return bool(
                segment_name.match(key_path_segment)
            )  # pylint: disable=no-member

        return segment_name == key_path_segment.upper()

    def _CompileKeyPathSegments(self):
        """Compiles the regular expressions of the key path segments.

        Returns:
          list[re.Pattern]: compiled regular expressions, where None indicates an
              invalid regular expression.
        """
        compiled_segments = []
        for segment_name in self._key_path_segments:
            if isinstance(segment_name, str):
                segment_name = self._CompileRegex(segment_name)

            compiled_segments.append(segment_name)

        return compiled_segments

    @classmethod
    def _CompileRegex(cls, pattern):
        """Compiles a regular expression for full case-insensitive matching.

        Args:
          pattern (str): regular expression pattern.

        Returns:
          re.Pattern: compiled regular expression or None if invalid.
        """
        # Allow '\n' to be matched by '.' and make '\w', '\W', '\b', '\B', '\d',
        # '\D', '\s' and '\S' Unicode safe.
        flags = re.DOTALL | re.UNICODE | re.IGNORECASE

        try:
            return re.compile(f"^{pattern:s}$", flags=flags)
        except re.error:
            return None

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

    def _InitializeValueName(self, value_name, value_name_glob, value_name_regex):
        """Initializes the value name matching attributes.

        Args:
          value_name (Optional[str]): name of a value the key must contain.
          value_name_glob (Optional[str]): glob pattern of a value name.
          value_name_regex (Optional[str]): regular expression of a value name.

        Raises:
          TypeError: if the value_name, value_name_glob or value_name_regex type
              is not supported.
          ValueError: if the value_name, value_name_glob or value_name_regex
              arguments are used at the same time.
        """
        value_name_arguments = [
            argument
            for argument in (value_name, value_name_glob, value_name_regex)
            if argument is not None
        ]

        if len(value_name_arguments) > 1:
            raise ValueError(
                (
                    "The value_name, value_name_glob and value_name_regex arguments "
                    "cannot be used at same time."
                )
            )

        if value_name is not None:
            if not isinstance(value_name, str):
                value_name_type = type(value_name)
                raise TypeError(f"Unsupported value_name type: {value_name_type!s}.")
            self._value_name = value_name

        elif value_name_glob is not None:
            if not isinstance(value_name_glob, str):
                value_name_glob_type = type(value_name_glob)
                raise TypeError(
                    f"Unsupported value_name_glob type: {value_name_glob_type!s}."
                )
            value_name_regex = glob2regex.Glob2Regex(value_name_glob)
            value_name_regex = value_name_regex.replace("\\/", "/")
            self._is_value_name_regex = True
            self._value_name_regex = self._CompileRegex(value_name_regex)

        elif value_name_regex is not None:
            if not isinstance(value_name_regex, str):
                value_name_regex_type = type(value_name_regex)
                raise TypeError(
                    f"Unsupported value_name_regex type: {value_name_regex_type!s}."
                )
            self._is_value_name_regex = True
            self._value_name_regex = self._CompileRegex(value_name_regex)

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
              the Windows Registry key contains a matching value, False if not.
        """
        if self._value_name is None and not self._is_value_name_regex:
            return True

        return next(self.GetMatchingValueNames(registry_key), None) is not None

    def GetMatchingValueNames(self, registry_key):
        """Retrieves the names of values in a key matching the find specification.

        Args:
          registry_key (WinRegistryKey): Windows Registry key.

        Yields:
          str: name of a matching value, where an empty string represents the
              default (or nameless) value.
        """
        if self._is_value_name_regex:
            if self._value_name_regex is None or not registry_key.number_of_values:
                return

            for registry_value in registry_key.GetValues():
                value_name = registry_value.name or ""
                if self._value_name_regex.match(value_name):
                    yield value_name
            return

        if self._value_name is not None:
            registry_value = registry_key.GetValueByName(self._value_name)
            if registry_value is not None:
                yield registry_value.name or ""
            return

        if not registry_key.number_of_values:
            return

        for registry_value in registry_key.GetValues():
            yield registry_value.name or ""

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
        self._found_mapped_version = None
        self._found_registry_key = None
        self._win_registry = win_registry

    def _FindInKey(self, registry_key, find_specs, segment_index, mapped_version=None):
        """Searches for matching keys within the Windows Registry key.

        Args:
          registry_key (WinRegistryKey): Windows Registry key.
          find_specs (list[FindSpec]): find specifications.
          segment_index (int): index of the key path segment to compare.
          mapped_version (Optional[int]): version of the mappings of the Windows
              Registry at the start of the search.

        Yields:
          str: key path of a matching Windows Registry key.
        """
        for matching_key, find_spec in self._FindKeysInKey(
            registry_key, find_specs, segment_index
        ):
            # TODO: add support for CompareTraits.
            if find_spec.CompareValueName(matching_key):
                # Note that virtual keys are not kept since these are not necessarily
                # backed by a Windows Registry file.
                if not isinstance(matching_key, virtual.VirtualWinRegistryKey):
                    self._found_mapped_version = mapped_version
                    self._found_registry_key = matching_key

                try:
                    yield matching_key.path
                finally:
                    self._found_registry_key = None

    def _FindKeysInKey(self, registry_key, find_specs, segment_index):
        """Searches for keys matching key path specifications within a key.

        Args:
          registry_key (WinRegistryKey): Windows Registry key.
          find_specs (list[FindSpec]): find specifications.
          segment_index (int): index of the key path segment to compare.

        Yields:
          tuple[WinRegistryKey, FindSpec]: matching Windows Registry key and
              find specification.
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
                    yield registry_key, find_spec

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

    def _FindValuesInKey(self, registry_key, find_specs, segment_index):
        """Searches for matching values within the Windows Registry key.

        Args:
          registry_key (WinRegistryKey): Windows Registry key.
          find_specs (list[FindSpec]): find specifications.
          segment_index (int): index of the key path segment to compare.

        Yields:
          tuple[str, str]: key path and value name of a matching Windows Registry
              value, where an empty string represents the default (or nameless)
              value.
        """
        for matching_key, find_spec in self._FindKeysInKey(
            registry_key, find_specs, segment_index
        ):
            key_path = None
            for value_name in find_spec.GetMatchingValueNames(matching_key):
                if key_path is None:
                    key_path = matching_key.path
                yield key_path, value_name

    def _GetMappedVersion(self):
        """Retrieves the version of the mappings of the Windows Registry.

        Returns:
          int: version, which changes when a Windows Registry file is mapped or the
              Windows Registry is closed, or None if not available.
        """
        # pylint: disable=protected-access
        return getattr(self._win_registry, "_mapped_version", None)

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

        # Note that the version is determined once, after GetRootKey has mapped the
        # Windows Registry files, since a search that is continued after the mappings
        # have changed can yield keys of a file that is no longer mapped.
        mapped_version = self._GetMappedVersion()
        for sub_registry_key in root_registry_key.GetSubkeys():
            yield from self._FindInKey(
                sub_registry_key, find_specs, 0, mapped_version=mapped_version
            )

    def FindValues(self, find_specs=None):
        """Searches for matching values within the Windows Registry.

        Args:
          find_specs (Optional[list[FindSpec]]): find specifications, where None
              will return all values of all allocated Windows Registry keys.

        Yields:
          tuple[str, str]: key path and value name of a matching Windows Registry
              value, where an empty string represents the default (or nameless)
              value.
        """
        if not find_specs:
            find_specs = [FindSpec()]

        root_registry_key = self._win_registry.GetRootKey()
        for sub_registry_key in root_registry_key.GetSubkeys():
            yield from self._FindValuesInKey(sub_registry_key, find_specs, 0)

    def GetKeyByPath(self, key_path):
        """Retrieves a Windows Registry key for a path specification.

        Note that a key path that was just yielded by Find is not looked up again,
        since a lookup by path scans the subkeys of every parent key, unless the
        mappings of the Windows Registry have changed since the start of the search.

        Args:
          key_path (str): key path.

        Returns:
          WinRegistryKey: Windows Registry key or None.
        """
        registry_key = self._found_registry_key
        if (
            registry_key is not None
            and self._found_mapped_version == self._GetMappedVersion()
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
