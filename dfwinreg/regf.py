"""Windows NT Registry (REGF) objects implementation using pyregf."""

import collections
import itertools

from dfdatetime import filetime as dfdatetime_filetime
from dfdatetime import semantic_time as dfdatetime_semantic_time

import pyregf

from dfwinreg import definitions
from dfwinreg import errors
from dfwinreg import interface
from dfwinreg import key_paths


class REGFWinRegistryFile(interface.WinRegistryFile):
    """Implementation of a Windows Registry file using pyregf."""

    # Maximum number of key path lookups to cache.
    _MAXIMUM_KEY_CACHE_SIZE = 4096

    def __init__(self, ascii_codepage="cp1252", key_path_prefix=""):
        """Initializes the Windows Registry file.

        Args:
          ascii_codepage (Optional[str]): ASCII string codepage.
          key_path_prefix (Optional[str]): Windows Registry key path prefix.
        """
        super().__init__(ascii_codepage=ascii_codepage, key_path_prefix=key_path_prefix)
        self._emulate_virtual_keys = False
        self._file_object = None
        self._key_helper = REGFWinRegistryKeyHelper()
        self._pyregf_key_cache = collections.OrderedDict()
        self._regf_file = pyregf.file()
        self._regf_file.set_ascii_codepage(ascii_codepage)

    @property
    def is_corrupted(self):
        """bool: True if the Windows Registry file is corrupted."""
        return self._regf_file.corrupted

    def _GetCurrentControlSetKey(self):
        """Retrieves the current control set key.

        Returns:
          pyregf.key: current control key or None if not available.
        """
        select_key = self._GetKeyByPathFromFile("\\Select")
        if not select_key:
            return None

        # To determine the current control set check:
        # 1. The "Current" value.
        # 2. The "Default" value.
        # 3. The "LastKnownGood" value.
        control_set = None
        for value_name in ("Current", "Default", "LastKnownGood"):
            value = select_key.get_value_by_name(value_name)
            if not value or value.type not in definitions.INTEGER_VALUE_TYPES:
                continue

            try:
                control_set = value.get_data_as_integer()
            except (OSError, OverflowError):
                continue

            # If the control set is 0 then we need to check the other values.
            if 0 < control_set <= 999:
                break

        if not control_set or control_set <= 0 or control_set > 999:
            return None

        return self._GetKeyByPathFromFile(f"\\ControlSet{control_set:03d}")

    def _GetKeyByPathFromFile(self, relative_key_path):
        """Retrieves the key for a specific path from the Windows Registry file.

        Args:
          relative_key_path (str): Windows Registry key path relative to the file.

        Returns:
          pyregf.key: Windows Registry key or None if not available.
        """
        # Note that str.upper() applies full Unicode case mapping, for example
        # "ß" is mapped to "SS", whereas libregf compares key names one character
        # at a time. Hence only ASCII key paths are upper-cased, which ensures
        # that a non-ASCII key path cannot collide with an ASCII key path.
        #
        # Also note that libregf ignores a single leading key path separator.
        lookup_key_path = relative_key_path.removeprefix("\\")
        if lookup_key_path.isascii():
            lookup_key_path = lookup_key_path.upper()

        # Note that a key path that does not exist is cached as None.
        if lookup_key_path in self._pyregf_key_cache:
            # Move the entry to the end, so that the least recently used is evicted.
            self._pyregf_key_cache.move_to_end(lookup_key_path)
            return self._pyregf_key_cache[lookup_key_path]

        try:
            pyregf_key = self._regf_file.get_key_by_path(relative_key_path)
        except OSError:
            pyregf_key = None

        if len(self._pyregf_key_cache) >= self._MAXIMUM_KEY_CACHE_SIZE:
            # Evict the least recently used entry.
            self._pyregf_key_cache.popitem(last=False)

        self._pyregf_key_cache[lookup_key_path] = pyregf_key
        return pyregf_key

    def AddCurrentControlSetKey(self, replace=False):
        """Adds a virtual current control set key.

        The virtual key is not added if the Windows Registry file already contains
        a CurrentControlSet key, so that the key stored in the file is not shadowed.

        Args:
          replace (Optional[bool]): True if an existing virtual key should be
              replaced.

        Raises:
          ValueError: if the virtual key already exists and replace is False.
        """
        if self._GetKeyByPathFromFile("\\CurrentControlSet"):
            return

        pyregf_key = self._GetCurrentControlSetKey()
        if pyregf_key:
            self._key_helper.AddVirtualKey(
                "\\CurrentControlSet", pyregf_key, replace=replace
            )
            self._emulate_virtual_keys = True

    def AddVirtualKey(self, relative_key_path, pyregf_key, replace=False):
        """Adds a virtual key.

        Args:
          relative_key_path (str): Windows Registry key path relative to the file.
          pyregf_key (pyregf.key): pyregf key object of the key.
          replace (Optional[bool]): True if an existing virtual key should be
              replaced.

        Raises:
          ValueError: if the virtual key already exists and replace is False.
        """
        self._key_helper.AddVirtualKey(relative_key_path, pyregf_key, replace=replace)
        self._emulate_virtual_keys = True

    def Close(self):
        """Closes the Windows Registry file."""
        self._emulate_virtual_keys = False
        self._key_helper = REGFWinRegistryKeyHelper()
        self._pyregf_key_cache.clear()
        self._regf_file.close()
        self._file_object = None

    def GetKeyByPath(self, key_path):
        """Retrieves the key for a specific path.

        Args:
          key_path (str): Windows Registry key path.

        Returns:
          WinRegistryKey: Windows Registry key or None if not available.
        """
        relative_key_path = self._GetRelativeKeyPath(key_path)
        if relative_key_path is None:
            return None

        if relative_key_path and relative_key_path[0] == "\\":
            relative_key_path = relative_key_path[1:]

        if not relative_key_path:
            return self.GetRootKey()

        if relative_key_path[0] == "\\" or "\\\\" in relative_key_path:
            return None

        if self._emulate_virtual_keys:
            registry_key = self._key_helper.GetKeyByPath(
                self._key_path_prefix, relative_key_path
            )
            if registry_key:
                return registry_key

        pyregf_key = self._GetKeyByPathFromFile(relative_key_path)
        return self._key_helper.CreateKey(
            self._key_path_prefix, f"\\{relative_key_path:s}", pyregf_key
        )

    def GetRootKey(self):
        """Retrieves the root key.

        Returns:
          WinRegistryKey: Windows Registry root key or None if not available.
        """
        pyregf_key = self._regf_file.get_root_key()
        return self._key_helper.CreateKey(self._key_path_prefix, "", pyregf_key)

    def Open(self, file_object):
        """Opens the Windows Registry file using a file-like object.

        Args:
          file_object (file): file-like object.

        Returns:
          bool: True if successful or False if not.
        """
        self._emulate_virtual_keys = False
        self._file_object = file_object
        self._key_helper = REGFWinRegistryKeyHelper()
        self._pyregf_key_cache.clear()
        self._regf_file.open_file_object(self._file_object)

        return True


class REGFWinRegistryKey(interface.WinRegistryKey):
    """Implementation of a Windows Registry key using pyregf."""

    def __init__(
        self, pyregf_key, key_helper=None, key_path_prefix="", relative_key_path=""
    ):
        """Initializes a Windows Registry key.

        Args:
          pyregf_key (pyregf.key): pyregf key object.
          key_helper (Optional[WinRegistryKeyHelper]): Windows Registry key helper.
          key_path_prefix (Optional[str]): Windows Registry key path prefix.
          relative_key_path (Optional[str]): relative Windows Registry key path.
        """
        super().__init__(
            key_helper=key_helper or REGFWinRegistryKeyHelper(),
            key_path_prefix=key_path_prefix,
            relative_key_path=relative_key_path,
        )
        self._pyregf_key = pyregf_key

    def _GetPyregfSubkeyByName(self, name):
        """Retrieves a pyregf subkey by name.

        Uses the subkey name index of the key helper when available, otherwise
        pyregf which scans the sub keys linearly.

        Args:
          name (str): name of the subkey.

        Returns:
          pyregf.key: pyregf subkey or None if not found.
        """
        if isinstance(self._key_helper, REGFWinRegistryKeyHelper):
            is_usable, subkey_index = self._key_helper.GetSubkeyIndexByName(
                self._relative_key_path, self._pyregf_key, name
            )
            if is_usable:
                if subkey_index is None:
                    return None
                return self._pyregf_key.get_sub_key(subkey_index)

        return self._pyregf_key.get_sub_key_by_name(name)

    @property
    def class_name(self):
        """str: class name of the key or None if not available."""
        return self._pyregf_key.class_name

    @property
    def is_corrupted(self):
        """bool: True if the Windows Registry key is corrupted."""
        return self._pyregf_key.corrupted

    @property
    def last_written_time(self):
        """dfdatetime.DateTimeValues: last written time."""
        timestamp = self._pyregf_key.get_last_written_time_as_integer()
        if timestamp == 0:
            return dfdatetime_semantic_time.SemanticTime("Not set")

        return dfdatetime_filetime.Filetime(timestamp=timestamp)

    @property
    def name(self):
        """str: name of the key."""
        return self._pyregf_key.name

    @property
    def number_of_subkeys(self):
        """int: number of subkeys within the key."""
        return self._pyregf_key.number_of_sub_keys

    @property
    def number_of_values(self):
        """int: number of values within the key."""
        return self._pyregf_key.number_of_values

    @property
    def offset(self):
        """int: offset of the key within the Windows Registry file or None."""
        return self._pyregf_key.offset

    def GetSubkeyByIndex(self, index):
        """Retrieves a subkey by index.

        Args:
          index (int): index of the subkey.

        Returns:
          WinRegistryKey: Windows Registry subkey.

        Raises:
          IndexError: if the index is out of bounds.
        """
        if index < 0 or index >= self._pyregf_key.number_of_sub_keys:
            raise IndexError("Index out of bounds.")

        pyregf_key = self._pyregf_key.get_sub_key(index)
        relative_key_path = key_paths.AppendKeyPathSegment(
            self._relative_key_path, pyregf_key.name
        )
        return self._key_helper.CreateKey(
            self._key_path_prefix, relative_key_path, pyregf_key
        )

    def GetSubkeyByName(self, name):
        """Retrieves a subkey by name.

        Args:
          name (str): name of the subkey.

        Returns:
          WinRegistryKey: Windows Registry subkey or None if not found.
        """
        pyregf_key = self._GetPyregfSubkeyByName(name)
        if not pyregf_key:
            return None

        relative_key_path = key_paths.AppendKeyPathSegment(
            self._relative_key_path, pyregf_key.name
        )
        return self._key_helper.CreateKey(
            self._key_path_prefix, relative_key_path, pyregf_key
        )

    def GetSubkeyByPath(self, key_path):
        """Retrieves a subkey by path.

        Args:
          key_path (str): path of the subkey.

        Returns:
          WinRegistryKey: Windows Registry subkey or None if not found.
        """
        if "\\\\" in key_path:
            return None

        relative_key_path = key_paths.AppendKeyPathSegment(
            self._relative_key_path, key_path
        )
        if self._key_helper.HasVirtualKeys():
            registry_key = self._key_helper.GetKeyByPath(
                self._key_path_prefix,
                relative_key_path.lstrip("\\"),
                minimum_path_length=len(self._relative_key_path.lstrip("\\")),
            )
            if registry_key:
                return registry_key

        try:
            if key_path and "\\" not in key_path:
                pyregf_key = self._GetPyregfSubkeyByName(key_path)
            else:
                pyregf_key = self._pyregf_key.get_sub_key_by_path(key_path)
        except OSError:
            return None

        if not pyregf_key:
            return None

        return self._key_helper.CreateKey(
            self._key_path_prefix, relative_key_path, pyregf_key
        )

    def GetSubkeys(self):
        """Retrieves all subkeys within the key.

        Yields:
          WinRegistryKey: Windows Registry subkey.
        """
        for pyregf_key in self._pyregf_key.sub_keys:
            relative_key_path = key_paths.AppendKeyPathSegment(
                self._relative_key_path, pyregf_key.name
            )
            yield self._key_helper.CreateKey(
                self._key_path_prefix, relative_key_path, pyregf_key
            )

    def GetValueByName(self, name):
        """Retrieves a value by name.

        Args:
          name (str): name of the value or an empty string for the default value.

        Returns:
          WinRegistryValue: Windows Registry value or None if not found.
        """
        pyregf_value = self._pyregf_key.get_value_by_name(name)
        if not pyregf_value:
            return None

        return REGFWinRegistryValue(pyregf_value)

    def GetValues(self):
        """Retrieves all values within the key.

        Yields:
          WinRegistryValue: Windows Registry value.
        """
        for pyregf_value in self._pyregf_key.values:
            yield REGFWinRegistryValue(pyregf_value)


class VirtualREGFWinRegistryKey(REGFWinRegistryKey):
    """Implementation of a virtual Windows Registry key using pyregf.

    Virtual Windows Registry keys are used to handle keys that do not exist on-disk but
    do exist at run-time, such as HKEY_LOCAL_MACHINE\\System\\CurrentControlSet.
    """

    def __init__(
        self,
        name,
        pyregf_key,
        key_helper=None,
        key_path_prefix="",
        relative_key_path="",
    ):
        """Initializes a virtual Windows Registry key.

        Args:
          name (str): name of the Windows Registry key.
          pyregf_key (pyregf.key): pyregf key object.
          key_helper (Optional[WinRegistryKeyHelper]): Windows Registry key helper.
          key_path_prefix (Optional[str]): Windows Registry key path prefix.
          relative_key_path (Optional[str]): relative Windows Registry key path.
        """
        super().__init__(
            pyregf_key,
            key_helper=key_helper,
            key_path_prefix=key_path_prefix,
            relative_key_path=relative_key_path,
        )
        self._name = name
        self._shadowed_subkeys_count = 0
        self._virtual_subkeys = []
        self._virtual_subkeys_by_name = {}

    @property
    def name(self):
        """str: name of the key."""
        return self._name

    @property
    def number_of_subkeys(self):
        """int: number of subkeys within the key."""
        number_of_keys = (
            self._pyregf_key.number_of_sub_keys - self._shadowed_subkeys_count
        )
        if self._virtual_subkeys:
            number_of_keys += len(self._virtual_subkeys)
        return number_of_keys

    def _GetVirtualSubKeyByName(self, name):
        """Retrieves a virtual subkey by name.

        Args:
          name (str): name of the Windows Registry subkey.

        Returns:
          tuple[str, pyregf.key]: name and pyregf key object of the virtual subkey.
        """
        lookup_name = name.upper()
        subkey_index = self._virtual_subkeys_by_name.get(lookup_name)
        if subkey_index is None:
            return None, None

        return self._virtual_subkeys[subkey_index]

    def AddVirtualSubKey(self, name, subkey):
        """Adds a virtual subkey.

        Args:
          name (str): name of the virtual Windows Registry subkey.
          subkey (pyregf.key): pyregf key object of the subkey.

        Raises:
          ValueError: if the virtual subkey already exists.
        """
        lookup_name = name.upper()
        if lookup_name in self._virtual_subkeys_by_name:
            raise ValueError(f"Subkey: {name:s} already set")

        if self._pyregf_key.get_sub_key_by_name(name) is not None:
            self._shadowed_subkeys_count += 1

        self._virtual_subkeys_by_name[lookup_name] = len(self._virtual_subkeys)
        self._virtual_subkeys.append((name, subkey))

    def GetSubkeyByIndex(self, index):
        """Retrieves a subkey by index.

        Args:
          index (int): index of the subkey.

        Returns:
          WinRegistryKey: Windows Registry subkey.

        Raises:
          IndexError: if the index is out of bounds.
        """
        if index < 0 or index >= self.number_of_subkeys:
            raise IndexError("Index out of bounds.")

        number_of_physical_subkeys = (
            self._pyregf_key.number_of_sub_keys - self._shadowed_subkeys_count
        )
        if index >= number_of_physical_subkeys:
            index -= number_of_physical_subkeys

            virtual_name, virtual_subkey = self._virtual_subkeys[index]
            relative_key_path = key_paths.AppendKeyPathSegment(
                self._relative_key_path, virtual_name
            )
            return self._key_helper.CreateVirtualKey(
                virtual_name,
                self._key_path_prefix,
                relative_key_path,
                virtual_subkey,
            )

        if not self._shadowed_subkeys_count:
            return super().GetSubkeyByIndex(index)

        physical_subkeys = (
            subkey
            for subkey in super().GetSubkeys()
            if subkey.name.upper() not in self._virtual_subkeys_by_name
        )
        return next(itertools.islice(physical_subkeys, index, index + 1))

    def GetSubkeyByName(self, name):
        """Retrieves a subkey by name.

        Args:
          name (str): name of the subkey.

        Returns:
          WinRegistryKey: Windows Registry subkey or None if not found.
        """
        virtual_name, virtual_sub_key = self._GetVirtualSubKeyByName(name)
        if virtual_sub_key:
            relative_key_path = key_paths.AppendKeyPathSegment(
                self._relative_key_path, virtual_name
            )
            return self._key_helper.CreateVirtualKey(
                virtual_name,
                self._key_path_prefix,
                relative_key_path,
                virtual_sub_key,
            )

        return super().GetSubkeyByName(name)

    def GetSubkeyByPath(self, key_path):
        """Retrieves a subkey by path.

        Args:
          key_path (str): path of the subkey.

        Returns:
          WinRegistryKey: Windows Registry subkey or None if not found.
        """
        if "\\\\" in key_path:
            return None

        key_path_segments = key_paths.SplitKeyPath(key_path)
        if not key_path_segments:
            return None

        virtual_name, virtual_sub_key = self._GetVirtualSubKeyByName(
            key_path_segments[0]
        )
        if virtual_sub_key:
            relative_key_path = key_paths.AppendKeyPathSegment(
                self._relative_key_path, virtual_name
            )
            virtual_key = self._key_helper.CreateVirtualKey(
                virtual_name,
                self._key_path_prefix,
                relative_key_path,
                virtual_sub_key,
            )
            key_path_segments.pop(0)
            if not key_path_segments:
                return virtual_key

            return virtual_key.GetSubkeyByPath("\\".join(key_path_segments))

        return super().GetSubkeyByPath("\\".join(key_path_segments))

    def GetSubkeys(self):
        """Retrieves all subkeys within the key.

        Yields:
          WinRegistryKey: Windows Registry subkey.
        """
        for subkey in super().GetSubkeys():
            if subkey.name.upper() not in self._virtual_subkeys_by_name:
                yield subkey

        for virtual_name, virtual_sub_key in self._virtual_subkeys:
            relative_key_path = key_paths.AppendKeyPathSegment(
                self._relative_key_path, virtual_name
            )
            yield self._key_helper.CreateVirtualKey(
                virtual_name,
                self._key_path_prefix,
                relative_key_path,
                virtual_sub_key,
            )


class REGFSubkeyNameIndexCache:
    """Cache of case-insensitive subkey name indexes of Windows Registry keys."""

    # Number of lookups by name of a key before its subkey name index is built.
    _SUBKEY_INDEX_LOOKUP_THRESHOLD = 3

    # Minimum number of subkeys for a key to get a subkey name index.
    _SUBKEY_INDEX_MINIMUM_SUBKEYS = 8

    # Maximum number of names in all the subkey name indexes combined.
    _MAXIMUM_SUBKEY_INDEX_NAMES = 100000

    # Maximum number of keys to track the number of lookups by name for.
    _MAXIMUM_SUBKEY_LOOKUP_COUNTS = 4096

    # Index value of keys that cannot be indexed.
    _NOT_INDEXED = object()

    def __init__(self):
        """Initializes the subkey name index cache."""
        super().__init__()
        self._subkey_lookup_counts = {}
        self._subkey_name_indexes = collections.OrderedDict()
        self._subkey_name_indexes_size = 0

    @classmethod
    def _IsASCII(cls, string):
        """Determines if a string only contains ASCII characters.

        Note that str.isascii() is not used since it can be false for ASCII strings
        created by pyregf.

        Args:
          string (str): string.

        Returns:
          bool: True if the string only contains ASCII characters.
        """
        try:
            string.encode("ascii")
        except UnicodeEncodeError:
            return False
        return True

    def _BuildSubkeyNameIndex(self, pyregf_key, number_of_subkeys):
        """Builds a case-insensitive subkey name index of a key.

        Args:
          pyregf_key (pyregf.key): pyregf key object.
          number_of_subkeys (int): number of subkeys.

        Returns:
          dict[str, int]: subkey index per upper-cased name, where the first subkey
              takes precedence in case of duplicate names, or _NOT_INDEXED if the
              key cannot be indexed safely, for example because it has non-ASCII
              subkey names for which case folding of pyregf and Python could differ.
        """
        subkey_name_index = {}
        try:
            for subkey_index in range(number_of_subkeys):
                name = pyregf_key.get_sub_key(subkey_index).name
                if not name or not self._IsASCII(name):
                    return self._NOT_INDEXED

                subkey_name_index.setdefault(name.upper(), subkey_index)

        except (AttributeError, OSError):
            return self._NOT_INDEXED

        return subkey_name_index

    def _GetSubkeyNameIndexSize(self, subkey_name_index):
        """Retrieves the size of a subkey name index.

        Args:
          subkey_name_index (dict[str, int]): subkey name index or _NOT_INDEXED.

        Returns:
          int: number of names in the index, where a key that cannot be indexed is
              counted as 1 name, so that the number of stored entries is bounded.
        """
        if subkey_name_index is self._NOT_INDEXED:
            return 1

        return len(subkey_name_index)

    def Clear(self):
        """Clears the subkey name indexes."""
        self._subkey_lookup_counts.clear()
        self._subkey_name_indexes.clear()
        self._subkey_name_indexes_size = 0

    def GetSubkeyIndexByName(self, relative_key_path, pyregf_key, name):
        """Retrieves the index of a subkey by name using a lazily built name index.

        The name index of a key is built after a number of lookups by name. Keys
        with too few or too many subkeys are never indexed and are not tracked.

        Args:
          relative_key_path (str): Windows Registry key path relative to the file.
          pyregf_key (pyregf.key): pyregf key object.
          name (str): name of the subkey.

        Returns:
          tuple[bool, int]: True if the name index could be used, in which case the
              subkey index or None if there is no such subkey, or False and None
              if the caller needs to fall back to pyregf.
        """
        offset = getattr(pyregf_key, "offset", None)
        if offset is None or not name or not self._IsASCII(name):
            return False, None

        # Note that the offset alone is not unique, since the key of a virtual key
        # can originate from another Windows Registry file.
        lookup_key = (relative_key_path.strip("\\").upper(), offset)

        name_index = self._subkey_name_indexes.get(lookup_key)
        if name_index is None:
            try:
                number_of_subkeys = pyregf_key.number_of_sub_keys
            except (AttributeError, OSError):
                return False, None

            if (
                number_of_subkeys < self._SUBKEY_INDEX_MINIMUM_SUBKEYS
                or number_of_subkeys > self._MAXIMUM_SUBKEY_INDEX_NAMES
            ):
                return False, None

            lookup_count = self._subkey_lookup_counts.get(lookup_key, 0) + 1
            if lookup_count < self._SUBKEY_INDEX_LOOKUP_THRESHOLD:
                if (
                    lookup_count == 1
                    and len(self._subkey_lookup_counts)
                    >= self._MAXIMUM_SUBKEY_LOOKUP_COUNTS
                ):
                    self._subkey_lookup_counts.clear()
                self._subkey_lookup_counts[lookup_key] = lookup_count
                return False, None

            self._subkey_lookup_counts.pop(lookup_key, None)

            name_index = self._BuildSubkeyNameIndex(pyregf_key, number_of_subkeys)
            name_index_size = self._GetSubkeyNameIndexSize(name_index)

            while (
                self._subkey_name_indexes
                and self._subkey_name_indexes_size + name_index_size
                > self._MAXIMUM_SUBKEY_INDEX_NAMES
            ):
                # Evict the least recently used index.
                _, evicted_name_index = self._subkey_name_indexes.popitem(last=False)
                self._subkey_name_indexes_size -= self._GetSubkeyNameIndexSize(
                    evicted_name_index
                )

            self._subkey_name_indexes_size += name_index_size
            self._subkey_name_indexes[lookup_key] = name_index

        else:
            # Move the index to the end, so that the least recently used is evicted.
            self._subkey_name_indexes.move_to_end(lookup_key)

        if name_index is self._NOT_INDEXED:
            return False, None

        return True, name_index.get(name.upper())


class REGFWinRegistryKeyHelper(interface.WinRegistryKeyHelper):
    """Windows Registry key helper."""

    def __init__(self):
        """Initializes the Windows Registry key helper."""
        super().__init__()
        self._subkey_name_index_cache = REGFSubkeyNameIndexCache()
        self._virtual_keys_by_path = {}
        self._virtual_subkeys_by_parent = {}

    def ClearCaches(self):
        """Clears the subkey name indexes."""
        self._subkey_name_index_cache.Clear()

    def GetSubkeyIndexByName(self, relative_key_path, pyregf_key, name):
        """Retrieves the index of a subkey by name using a lazily built name index.

        Args:
          relative_key_path (str): Windows Registry key path relative to the file.
          pyregf_key (pyregf.key): pyregf key object.
          name (str): name of the subkey.

        Returns:
          tuple[bool, int]: True if the name index could be used, in which case the
              subkey index or None if there is no such subkey, or False and None
              if the caller needs to fall back to pyregf.
        """
        return self._subkey_name_index_cache.GetSubkeyIndexByName(
            relative_key_path, pyregf_key, name
        )

    def AddVirtualKey(self, relative_key_path, pyregf_key, replace=False):
        """Adds a virtual key.

        Args:
          relative_key_path (str): Windows Registry key path relative to the file,
              with a leading key path segment separator.
          pyregf_key (pyregf.key): pyregf key object of the key.
          replace (Optional[bool]): True if an existing virtual key should be
              replaced.

        Raises:
          ValueError: if the relative key path is invalid, or if the virtual key
              already exists and replace is False.
        """
        if not relative_key_path.startswith("\\") or relative_key_path.endswith("\\"):
            raise ValueError(f"Unsupported relative key path: {relative_key_path:s}")

        lookup_key_path = relative_key_path.upper()
        if lookup_key_path in self._virtual_keys_by_path and not replace:
            raise ValueError(f"Key: {relative_key_path:s} already set")

        # Note that the key path can have been indexed with another key.
        self.ClearCaches()

        self._virtual_keys_by_path[lookup_key_path] = (relative_key_path, pyregf_key)

        parent_key_path, name = relative_key_path.rsplit("\\", maxsplit=1)
        parent_subkeys = self._virtual_subkeys_by_parent.setdefault(
            parent_key_path.upper(), {}
        )
        parent_subkeys[name.upper()] = (name, pyregf_key)

    def CreateKey(self, key_path_prefix, relative_key_path, pyregf_key):
        """Creates a Windows Registry key.

        Args:
          key_path_prefix (str): Windows Registry key path prefix.
          relative_key_path (str): Windows Registry key path relative to the file,
              with a leading key path segment separator.
          pyregf_key (pyregf.key): pyregf key object.

        Returns:
          WinRegistryKey: Windows Registry key or None if pyregf key object is not
              set.
        """
        if not pyregf_key:
            return None

        virtual_subkeys = None
        if self._virtual_subkeys_by_parent:
            lookup_key_path = relative_key_path.upper()
            virtual_subkeys = self._virtual_subkeys_by_parent.get(lookup_key_path)

        if not virtual_subkeys:
            return REGFWinRegistryKey(
                pyregf_key,
                key_helper=self,
                key_path_prefix=key_path_prefix,
                relative_key_path=relative_key_path,
            )

        name = relative_key_path.rsplit("\\", maxsplit=1)[-1]
        return self.CreateVirtualKey(
            name,
            key_path_prefix,
            relative_key_path,
            pyregf_key,
            virtual_subkeys=virtual_subkeys,
        )

    def CreateVirtualKey(
        self,
        name,
        key_path_prefix,
        relative_key_path,
        pyregf_key,
        virtual_subkeys=None,
    ):
        """Creates a virtual Windows Registry key with any virtual subkeys.

        Args:
          name (str): name of the Windows Registry key.
          key_path_prefix (str): Windows Registry key path prefix.
          relative_key_path (str): Windows Registry key path relative to the file,
              with a leading key path segment separator.
          pyregf_key (pyregf.key): pyregf key object.
          virtual_subkeys (Optional[dict[str, tuple[str, pyregf.key]]]): virtual
              subkeys per upper-case name, where None triggers a lookup.

        Returns:
          VirtualREGFWinRegistryKey: virtual Windows Registry key.
        """
        registry_key = VirtualREGFWinRegistryKey(
            name,
            pyregf_key,
            key_helper=self,
            key_path_prefix=key_path_prefix,
            relative_key_path=relative_key_path,
        )

        if virtual_subkeys is None and self._virtual_subkeys_by_parent:
            virtual_subkeys = self._virtual_subkeys_by_parent.get(
                relative_key_path.upper()
            )

        if virtual_subkeys:
            for subkey_name, pyregf_subkey in virtual_subkeys.values():
                registry_key.AddVirtualSubKey(subkey_name, pyregf_subkey)

        return registry_key

    def GetKeyByPath(self, key_path_prefix, relative_key_path, minimum_path_length=0):
        """Retrieves a key.

        Args:
          key_path_prefix (str): Windows Registry key path prefix.
          relative_key_path (str): Windows Registry key path relative to the file,
              without a leading key path segment separator.
          minimum_path_length (Optional[int]): minimum length of a virtual key
              path (without leading separator) to consider.

        Returns:
          WinRegistryKey: Windows Registry key or None if not found.
        """
        lookup_key_path = None
        longest_match_length = minimum_path_length
        relative_sub_key_path = None

        # TODO: use scan tree of path segments for faster lookup.
        relative_key_path_upper = relative_key_path.upper()
        for virtual_key_path in self._virtual_keys_by_path:
            # Note that the virtual key path starts with a key path segment
            # separator but relative key path does not.
            virtual_key_path_length = len(virtual_key_path) - 1
            if (
                virtual_key_path_length > longest_match_length
                and relative_key_path_upper.startswith(virtual_key_path[1:])
                and relative_key_path_upper[virtual_key_path_length:][:1] in ("", "\\")
            ):
                lookup_key_path = virtual_key_path
                longest_match_length = virtual_key_path_length
                relative_sub_key_path = relative_key_path[virtual_key_path_length:]

        if not lookup_key_path:
            return None

        virtual_key_path, pyregf_key = self._virtual_keys_by_path[lookup_key_path]
        _, name = virtual_key_path.rsplit("\\", maxsplit=1)
        registry_key = self.CreateVirtualKey(
            name, key_path_prefix, virtual_key_path, pyregf_key
        )
        if not relative_sub_key_path or not relative_sub_key_path.strip("\\"):
            return registry_key

        return registry_key.GetSubkeyByPath(relative_sub_key_path)

    def HasVirtualKeys(self):
        """Determines if any virtual keys are registered.

        Returns:
          bool: True if virtual keys are registered, False otherwise.
        """
        return bool(self._virtual_keys_by_path)


class REGFWinRegistryValue(interface.WinRegistryValue):
    """Implementation of a Windows Registry value using pyregf."""

    def __init__(self, pyregf_value):
        """Initializes a Windows Registry value.

        Args:
          pyregf_value (pyregf.value): pyregf value object.
        """
        super().__init__()
        self._pyregf_value = pyregf_value

    @property
    def data(self):
        """bytes: value data as a byte string.

        Raises:
          WinRegistryValueError: if the value data cannot be read.
        """
        try:
            return self._pyregf_value.data
        except OSError as exception:
            raise errors.WinRegistryValueError(
                (
                    f"Unable to read data from value: {self._pyregf_value.name!s} "
                    f"with error: {exception!s}"
                )
            )

    @property
    def data_type(self):
        """int: data type."""
        return self._pyregf_value.type

    @property
    def is_corrupted(self):
        """bool: True if the Windows Registry value is corrupted."""
        return self._pyregf_value.corrupted

    @property
    def name(self):
        """str: name of the value."""
        return self._pyregf_value.name

    @property
    def offset(self):
        """int: offset of the value within the Windows Registry file."""
        return self._pyregf_value.offset

    def GetDataAsObject(self):
        """Retrieves the data as an object.

        Returns:
          object: data as a Python type.

        Raises:
          WinRegistryValueError: if the value data cannot be read.
        """
        try:
            value_type = self._pyregf_value.type

            if value_type in self._STRING_VALUE_TYPES:
                value_data = self._pyregf_value.get_data_as_string()

            elif value_type in definitions.INTEGER_VALUE_TYPES:
                value_data = self._pyregf_value.get_data_as_integer()

            elif value_type == definitions.REG_MULTI_SZ:
                value_data = self._pyregf_value.get_data_as_multi_string()

            else:
                value_data = self._pyregf_value.data

        except (OSError, OverflowError) as exception:
            raise errors.WinRegistryValueError(
                (
                    f"Unable to read data from value: {self._pyregf_value.name!s} "
                    f"with error: {exception!s}"
                )
            )

        return value_data
