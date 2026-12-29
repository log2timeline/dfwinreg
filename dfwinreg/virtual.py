"""Virtual Windows Registry key implementation."""

import itertools

from dfwinreg import interface
from dfwinreg import key_paths


class MergedWinRegistryKey(interface.WinRegistryKey):
    """Merged view of two Windows Registry keys.

    Keys and values from the primary key take precedence over those from the fallback
    key, such as HKEY_CURRENT_USER\\Software\\Classes over
    HKEY_LOCAL_MACHINE\\Software\\Classes in HKEY_CLASSES_ROOT.
    """

    def __init__(
        self,
        primary_key,
        fallback_key,
        key_helper=None,
        key_path_prefix="",
        relative_key_path="",
    ):
        """Initializes a merged Windows Registry key.

        Args:
          primary_key (WinRegistryKey): primary Windows Registry key whose
              subkeys, values and metadata take precedence.
          fallback_key (WinRegistryKey): fallback Windows Registry key.
          key_helper (Optional[WinRegistryKeyHelper]): Windows Registry key helper.
          key_path_prefix (Optional[str]): Windows Registry key path prefix.
          relative_key_path (Optional[str]): relative Windows Registry key path.
        """
        super().__init__(
            key_helper=key_helper,
            key_path_prefix=key_path_prefix,
            relative_key_path=relative_key_path,
        )
        self._fallback_key = fallback_key
        self._primary_key = primary_key

    @property
    def class_name(self):
        """str: class name of the key or None if not available."""
        return self._primary_key.class_name

    @property
    def is_corrupted(self):
        """bool: True if either of the Windows Registry keys is corrupted."""
        return self._primary_key.is_corrupted or self._fallback_key.is_corrupted

    @property
    def last_written_time(self):
        """dfdatetime.DateTimeValues: last written time or None."""
        return self._primary_key.last_written_time

    @property
    def name(self):
        """str: name of the key."""
        return self._primary_key.name

    @property
    def number_of_subkeys(self):
        """int: number of subkeys within the key."""
        number_of_primary_subkeys = self._primary_key.number_of_subkeys
        if not number_of_primary_subkeys:
            return self._fallback_key.number_of_subkeys

        if not self._fallback_key.number_of_subkeys:
            return number_of_primary_subkeys

        primary_subkey_names = {
            subkey.name.upper() for subkey in self._primary_key.GetSubkeys()
        }
        fallback_only_count = sum(
            1
            for subkey in self._fallback_key.GetSubkeys()
            if subkey.name.upper() not in primary_subkey_names
        )
        return number_of_primary_subkeys + fallback_only_count

    @property
    def number_of_values(self):
        """int: number of values within the key."""
        number_of_primary_values = self._primary_key.number_of_values
        if not number_of_primary_values:
            return self._fallback_key.number_of_values

        if not self._fallback_key.number_of_values:
            return number_of_primary_values

        primary_value_names = {
            (registry_value.name or "").upper()
            for registry_value in self._primary_key.GetValues()
        }
        fallback_only_count = sum(
            1
            for registry_value in self._fallback_key.GetValues()
            if (registry_value.name or "").upper() not in primary_value_names
        )
        return number_of_primary_values + fallback_only_count

    @property
    def offset(self):
        """int: offset of the key within the Windows Registry file or None."""
        return self._primary_key.offset

    @property
    def path(self):
        """str: Windows Registry key path."""
        if self._key_path_prefix or self._relative_key_path:
            return super().path

        return self._primary_key.path

    def _CreateMergedSubkey(self, primary_subkey, fallback_subkey):
        """Creates a merged subkey preserving any explicit key path.

        Args:
          primary_subkey (WinRegistryKey): primary Windows Registry subkey.
          fallback_subkey (WinRegistryKey): fallback Windows Registry subkey.

        Returns:
          MergedWinRegistryKey: merged Windows Registry subkey.
        """
        if self._key_path_prefix or self._relative_key_path:
            relative_key_path = key_paths.AppendPathSegment(
                self._relative_key_path, primary_subkey.name
            )
            return MergedWinRegistryKey(
                primary_subkey,
                fallback_subkey,
                key_path_prefix=self._key_path_prefix,
                relative_key_path=relative_key_path,
            )

        return MergedWinRegistryKey(primary_subkey, fallback_subkey)

    def GetSubkeyByIndex(self, index):
        """Retrieves a subkey by index.

        Args:
          index (int): index of the subkey.

        Returns:
          WinRegistryKey: Windows Registry subkey.

        Raises:
          IndexError: if the index is out of bounds.
        """
        if index < 0:
            raise IndexError("Index out of bounds.")

        number_of_primary_subkeys = self._primary_key.number_of_subkeys
        if not number_of_primary_subkeys:
            return self._fallback_key.GetSubkeyByIndex(index)

        if not self._fallback_key.number_of_subkeys:
            return self._primary_key.GetSubkeyByIndex(index)

        if index < number_of_primary_subkeys:
            primary_subkey = self._primary_key.GetSubkeyByIndex(index)
            fallback_subkey = self._fallback_key.GetSubkeyByName(primary_subkey.name)
            if fallback_subkey is not None:
                return self._CreateMergedSubkey(primary_subkey, fallback_subkey)
            return primary_subkey

        fallback_offset = index - number_of_primary_subkeys
        primary_subkey_names = {
            subkey.name.upper() for subkey in self._primary_key.GetSubkeys()
        }
        fallback_only_subkeys = (
            subkey
            for subkey in self._fallback_key.GetSubkeys()
            if subkey.name.upper() not in primary_subkey_names
        )
        subkey = next(
            itertools.islice(
                fallback_only_subkeys, fallback_offset, fallback_offset + 1
            ),
            None,
        )
        if subkey is None:
            raise IndexError("Index out of bounds.")

        return subkey

    def GetSubkeyByName(self, name):
        """Retrieves a subkey by name.

        Args:
          name (str): name of the subkey.

        Returns:
          WinRegistryKey: Windows Registry subkey or None if not found.
        """
        primary_subkey = self._primary_key.GetSubkeyByName(name)
        fallback_subkey = self._fallback_key.GetSubkeyByName(name)
        if primary_subkey and fallback_subkey:
            return self._CreateMergedSubkey(primary_subkey, fallback_subkey)

        return primary_subkey or fallback_subkey

    def GetSubkeyByPath(self, key_path):
        """Retrieves a subkey by path.

        Args:
          key_path (str): path of the subkey.

        Returns:
          WinRegistryKey: Windows Registry subkey or None if not found.
        """
        subkey = self
        for path_segment in key_paths.SplitKeyPath(key_path):
            subkey = subkey.GetSubkeyByName(path_segment)
            if not subkey:
                break

        return subkey

    def GetSubkeys(self):
        """Retrieves all subkeys within the key.

        Yields:
          WinRegistryKey: Windows Registry subkey.
        """
        if not self._primary_key.number_of_subkeys:
            yield from self._fallback_key.GetSubkeys()
            return

        if not self._fallback_key.number_of_subkeys:
            yield from self._primary_key.GetSubkeys()
            return

        primary_subkey_names = {
            subkey.name.upper() for subkey in self._primary_key.GetSubkeys()
        }
        fallback_matches = {}
        fallback_only_indexes = []
        for index, fallback_subkey in enumerate(self._fallback_key.GetSubkeys()):
            name_upper = fallback_subkey.name.upper()
            if name_upper in primary_subkey_names:
                fallback_matches.setdefault(name_upper, index)
            else:
                fallback_only_indexes.append(index)

        for primary_subkey in self._primary_key.GetSubkeys():
            fallback_index = fallback_matches.get(primary_subkey.name.upper())
            if fallback_index is not None:
                fallback_subkey = self._fallback_key.GetSubkeyByIndex(fallback_index)
                yield self._CreateMergedSubkey(primary_subkey, fallback_subkey)
            else:
                yield primary_subkey

        for fallback_index in fallback_only_indexes:
            yield self._fallback_key.GetSubkeyByIndex(fallback_index)

    def GetValueByName(self, name):
        """Retrieves a value by name.

        Args:
          name (str): name of the value or an empty string for the default value.

        Returns:
          WinRegistryValue: Windows Registry value or None if not found.
        """
        registry_value = self._primary_key.GetValueByName(name)
        if registry_value is not None:
            return registry_value

        return self._fallback_key.GetValueByName(name)

    def GetValues(self):
        """Retrieves all values within the key.

        Yields:
          WinRegistryValue: Windows Registry value.
        """
        if not self._primary_key.number_of_values:
            yield from self._fallback_key.GetValues()
            return

        if not self._fallback_key.number_of_values:
            yield from self._primary_key.GetValues()
            return

        primary_value_names = set()
        for registry_value in self._primary_key.GetValues():
            primary_value_names.add((registry_value.name or "").upper())
            yield registry_value

        for registry_value in self._fallback_key.GetValues():
            if (registry_value.name or "").upper() not in primary_value_names:
                yield registry_value


class VirtualWinRegistryKey(interface.WinRegistryKey):
    """Virtual Windows Registry key.

    Virtual Windows Registry keys are keys that do not exist on-disk but do exist at
    run-time, such as HKEY_LOCAL_MACHINE\\System. The virtual key is used to "mount" the
    SYSTEM Windows Registry file onto the key HKEY_LOCAL_MACHINE\\System.
    """

    # TODO: move registry to key_helper
    def __init__(
        self,
        name,
        key_helper=None,
        key_path_prefix="",
        registry=None,
        registry_key=None,
        relative_key_path="",
    ):
        """Initializes a Windows Registry key.

        Args:
          name (str): name of the Windows Registry key.
          key_helper (Optional[WinRegistryKeyHelper]): Windows Registry key helper.
          key_path_prefix (Optional[str]): Windows Registry key path prefix.
          registry (Optional[WinRegistry]): Windows Registry.
          registry_key (Optional[WinRegistryKey]): resolved Windows Registry key,
              where the virtual key and its subkeys represent the resolved key
              and its subkeys under the path of the virtual key, such as
              HKEY_LOCAL_MACHINE\\Software\\Classes under HKEY_CLASSES_ROOT.
          relative_key_path (Optional[str]): relative Windows Registry key path.
        """
        super().__init__(
            key_helper=key_helper,
            key_path_prefix=key_path_prefix,
            relative_key_path=relative_key_path,
        )
        self._name = name
        self._registry = None if registry_key else registry
        self._registry_key = registry_key
        self._registry_subkeys_pending = bool(registry_key)
        self._subkeys = []
        self._subkeys_by_name = {}
        self._unresolved_version = None
        self._wrap_registry_subkeys = bool(registry_key)

    @property
    def class_name(self):
        """str: class name of the key or None if not available."""
        if not self._registry_key and self._registry:
            self._GetKeyFromRegistry()

        if not self._registry_key:
            return None

        return self._registry_key.class_name

    @property
    def is_corrupted(self):
        """bool: True if the Windows Registry key is corrupted."""
        if not self._registry_key and self._registry:
            self._GetKeyFromRegistry()

        if not self._registry_key:
            return False

        return self._registry_key.is_corrupted

    @property
    def last_written_time(self):
        """dfdatetime.DateTimeValues: last written time or None."""
        if not self._registry_key and self._registry:
            self._GetKeyFromRegistry()

        if not self._registry_key:
            return None

        return self._registry_key.last_written_time

    @property
    def name(self):
        """str: name of the key."""
        return self._name

    @property
    def number_of_subkeys(self):
        """int: number of subkeys within the key."""
        if not self._registry_key and self._registry:
            self._GetKeyFromRegistry()

        if self._HasOnlyRegistrySubkeys():
            return self._registry_key.number_of_subkeys

        self._AddRegistrySubkeys()

        return len(self._subkeys)

    @property
    def number_of_values(self):
        """int: number of values within the key."""
        if not self._registry_key and self._registry:
            self._GetKeyFromRegistry()

        if self._registry_key:
            return self._registry_key.number_of_values

        return 0

    @property
    def offset(self):
        """int: offset of the key within the Windows Registry file or None."""
        if not self._registry_key and self._registry:
            self._GetKeyFromRegistry()

        if not self._registry_key:
            return None

        return self._registry_key.offset

    def _AddRegistrySubkeys(self):
        """Adds the subkeys of the resolved Windows Registry key, if pending.

        If the virtual key was created with a resolved Windows Registry key, the subkeys
        are wrapped in virtual keys, so that their paths are relative to the virtual key
        and the (possibly shared) subkeys are not changed.
        """
        if not self._registry_subkeys_pending:
            return

        self._registry_subkeys_pending = False

        for sub_registry_key in self._registry_key.GetSubkeys():
            if self._wrap_registry_subkeys:
                sub_registry_key = self._WrapSubkey(sub_registry_key)

            name_upper = sub_registry_key.name.upper()
            existing_index = self._subkeys_by_name.get(name_upper)
            if existing_index is not None:
                existing_key = self._subkeys[existing_index]
                # Replace unresolved virtual placeholder subkeys (such as the
                # pre-created SAM, Security, Software and System keys under
                # HKEY_LOCAL_MACHINE when a Windows 9x SYSTEM.DAT hive is mapped
                # afterwards), while preserving explicitly added subkeys.
                # pylint: disable=protected-access
                if (
                    isinstance(existing_key, VirtualWinRegistryKey)
                    and existing_key._registry_key is None
                    and not existing_key._subkeys
                ):
                    self._subkeys[existing_index] = sub_registry_key
                    self._SetSubkeyPath(sub_registry_key.name, sub_registry_key)
                continue

            self.AddSubkey(sub_registry_key.name, sub_registry_key)

    def _GetKeyFromRegistry(self):
        """Determines the key from the Windows Registry.

        The subkeys of the Windows Registry key are only added to the virtual key when
        they are first needed. A failed lookup is not repeated until the mappings of the
        Windows Registry have changed.
        """
        if not self._registry:
            return

        # pylint: disable=protected-access
        mapped_version = getattr(self._registry, "_mapped_version", None)

        if mapped_version is not None and self._unresolved_version == mapped_version:
            return

        key_path = self.path
        try:
            self._registry_key = self._registry.GetKeyByPath(key_path)
        except RuntimeError:
            pass

        if not self._registry_key:
            self._unresolved_version = mapped_version
            return

        # Prevent wrapping the resolved key twice, for example if HKEY_CLASSES_ROOT
        # is resolved after the root key was created.
        if (
            isinstance(self._registry_key, VirtualWinRegistryKey)
            and self._registry_key._wrap_registry_subkeys
        ):
            self._registry_key = self._registry_key._registry_key
            self._wrap_registry_subkeys = True

        self._registry_subkeys_pending = True
        self._registry = None

    def _HasOnlyRegistrySubkeys(self):
        """Determines if all subkeys are those of the wrapped Windows Registry key.

        If so the subkeys can be wrapped on demand, without keeping them in memory.

        Returns:
          bool: True if the virtual key wraps the subkeys of a resolved Windows
              Registry key and no other subkeys were added, False otherwise.
        """
        return (
            self._wrap_registry_subkeys
            and self._registry_subkeys_pending
            and not self._subkeys
        )

    def _SetSubkeyPath(self, name, registry_key):
        """Updates the key path prefix and relative key path of a subkey.

        Args:
          name (str): name of the Windows Registry subkey.
          registry_key (WinRegistryKey): Windows Registry subkey.
        """
        relative_key_path = key_paths.AppendPathSegment(self._relative_key_path, name)

        # pylint: disable=protected-access
        if registry_key._key_path_prefix:
            if not registry_key._relative_key_path:
                registry_key._key_path_prefix = key_paths.AppendKeyPathSegment(
                    self._key_path_prefix, relative_key_path
                )
        else:
            registry_key._key_path_prefix = self._key_path_prefix
            registry_key._relative_key_path = relative_key_path

    def _WrapSubkey(self, registry_key):
        """Wraps a subkey of the resolved Windows Registry key in a virtual key.

        Args:
          registry_key (WinRegistryKey): subkey of the resolved Windows Registry key.

        Returns:
          VirtualWinRegistryKey: virtual key with a path relative to this key.
        """
        name = registry_key.name
        return VirtualWinRegistryKey(
            name,
            key_path_prefix=self._key_path_prefix,
            registry_key=registry_key,
            relative_key_path=key_paths.AppendPathSegment(
                self._relative_key_path, name
            ),
        )

    def AddSubkey(self, name, registry_key):
        """Adds a subkey.

        Args:
          name (str): name of the Windows Registry subkey.
          registry_key (WinRegistryKey): Windows Registry subkey.

        Raises:
          KeyError: if the subkey already exists.
        """
        self._AddRegistrySubkeys()

        name_upper = name.upper()
        if name_upper in self._subkeys_by_name:
            raise KeyError(f"Subkey: {name:s} already exists.")

        self._subkeys_by_name[name_upper] = len(self._subkeys)
        self._subkeys.append(registry_key)
        self._SetSubkeyPath(name, registry_key)

    def GetSubkeyByIndex(self, index):
        """Retrieves a subkey by index.

        Args:
          index (int): index of the subkey.

        Returns:
          WinRegistryKey: Windows Registry subkey or None if not found.

        Raises:
          IndexError: if the index is out of bounds.
        """
        if not self._registry_key and self._registry:
            self._GetKeyFromRegistry()

        if self._HasOnlyRegistrySubkeys():
            return self._WrapSubkey(self._registry_key.GetSubkeyByIndex(index))

        self._AddRegistrySubkeys()

        if index < 0 or index >= len(self._subkeys):
            raise IndexError("Index out of bounds.")

        return self._subkeys[index]

    def GetSubkeyByName(self, name):
        """Retrieves a subkey by name.

        Args:
          name (str): name of the subkey.

        Returns:
          WinRegistryKey: Windows Registry subkey or None if not found.
        """
        if not self._registry_key and self._registry:
            self._GetKeyFromRegistry()

        if self._HasOnlyRegistrySubkeys():
            sub_registry_key = self._registry_key.GetSubkeyByName(name)
            if not sub_registry_key:
                return None

            return self._WrapSubkey(sub_registry_key)

        self._AddRegistrySubkeys()

        index = self._subkeys_by_name.get(name.upper())
        if index is None:
            return None

        return self._subkeys[index]

    def GetSubkeyByPath(self, key_path):
        """Retrieves a subkey by path.

        Args:
          key_path (str): path of the subkey.

        Returns:
          WinRegistryKey: Windows Registry subkey or None if not found.
        """
        subkey = self
        for path_segment in key_paths.SplitKeyPath(key_path):
            subkey = subkey.GetSubkeyByName(path_segment)
            if not subkey:
                break

        return subkey

    def GetSubkeys(self):
        """Retrieves all subkeys within the key.

        Yields:
          WinRegistryKey: Windows Registry subkey.
        """
        if not self._registry_key and self._registry:
            self._GetKeyFromRegistry()

        if self._HasOnlyRegistrySubkeys():
            for sub_registry_key in self._registry_key.GetSubkeys():
                yield self._WrapSubkey(sub_registry_key)

            return

        self._AddRegistrySubkeys()

        yield from self._subkeys

    def GetValueByName(self, name):
        """Retrieves a value by name.

        Args:
          name (str): name of the value or an empty string for the default value.

        Returns:
          WinRegistryValue: Windows Registry value or None if not found.
        """
        if not self._registry_key and self._registry:
            self._GetKeyFromRegistry()

        if not self._registry_key:
            return None

        return self._registry_key.GetValueByName(name)

    def GetValues(self):
        """Retrieves all values within the key.

        Yields:
          WinRegistryValue: Windows Registry value.
        """
        if not self._registry_key and self._registry:
            self._GetKeyFromRegistry()

        if self._registry_key:
            yield from self._registry_key.GetValues()
