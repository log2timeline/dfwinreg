#!/usr/bin/env python3
"""Tests for the REGF Windows Registry back-end."""

import unittest

from dfwinreg import definitions
from dfwinreg import errors
from dfwinreg import interface
from dfwinreg import regf

from tests import test_lib


class FakePyREGFKey:
    """Fake pyregf key for testing."""

    def __init__(self, corrupted=False):
        """Initializes a fake pyregf key.

        Args:
          corrupted (Optional[bool]): True if the key is corrupted.
        """
        super().__init__()
        self.corrupted = corrupted
        self.number_of_sub_keys = 1

    # pylint: disable=invalid-name,redundant-returns-doc,unused-argument

    def get_last_written_time_as_integer(self):
        """Retrieves the last written time as an integer.

        Returns:
          int: last written time, which will be 0 for testing.
        """
        return 0

    def get_sub_key(self, sub_key_index):
        """Retrieves a specific sub key.

        Returns:
          pyregf.key: sub key, which will be None for testing.
        """
        return None

    def get_sub_key_by_name(self, name):
        """Retrieves a specific sub key by name.

        Returns:
          pyregf.key: sub key, which will be None for testing.
        """
        return None

    def get_sub_key_by_path(self, key_path):
        """Raises OSError when retrieving a sub key by path.

        Raises:
          OSError: always, for testing.
        """
        raise OSError("raised for testing purposes.")


class FakePyREGFFile:
    """Fake pyregf file for testing.

    Attributes:
      corrupted (bool): True if the file is corrupted.
      key_paths (list[str]): key paths passed to get_key_by_path.
    """

    def __init__(self, keys=None, corrupted=False):
        """Initializes a fake pyregf file.

        Args:
          keys (Optional[dict[str, object]]): pyregf keys per key path.
          corrupted (Optional[bool]): True if the file is corrupted.
        """
        super().__init__()
        self._keys = {
            self._GetComparableKeyPath(key_path): pyregf_key
            for key_path, pyregf_key in (keys or {}).items()
        }
        self.corrupted = corrupted
        self.key_paths = []

    def _GetComparableKeyPath(self, key_path):
        """Retrieves a key path that can be compared case-insensitively.

        Similar to libregf, every character is upper-cased individually, so
        that for example "ß" is not mapped to "SS".

        Args:
          key_path (str): key path.

        Returns:
          str: comparable key path.
        """
        return "".join(
            character.upper() if len(character.upper()) == 1 else character
            for character in key_path
        )

    # pylint: disable=invalid-name

    def get_key_by_path(self, key_path):
        """Retrieves a key by path.

        Args:
          key_path (str): key path.

        Returns:
          object: pyregf key or None if not available.
        """
        self.key_paths.append(key_path)
        return self._keys.get(self._GetComparableKeyPath(key_path), None)


class TestREGFWinRegistryFileWithCurrentControlSet(regf.REGFWinRegistryFile):
    """REGF Windows Registry file that contains a CurrentControlSet key."""

    def _GetKeyByPathFromFile(self, relative_key_path):
        """Retrieves the key for a specific path from the Windows Registry file.

        Args:
          relative_key_path (str): Windows Registry key path relative to the file.

        Returns:
          pyregf.key: Windows Registry key or None if not available.
        """
        if relative_key_path.lstrip("\\").upper() == "CURRENTCONTROLSET":
            relative_key_path = "\\ControlSet001"

        return super()._GetKeyByPathFromFile(relative_key_path)


class FakePyREGFValue:
    """Fake pyregf value for testing.

    Attributes:
      corrupted (bool): True if the value is corrupted.
      name (str): name of the value.
      type (int): value type.
    """

    # pylint: disable=invalid-name

    def __init__(
        self,
        exception=None,
        name="Test",
        value_type=definitions.REG_SZ,
        corrupted=False,
    ):
        """Initializes a fake pyregf value.

        Args:
          exception (Optional[Exception]): exception to raise on reads.
          name (Optional[str]): name of the value.
          value_type (Optional[int]): value type.
          corrupted (Optional[bool]): True if the value is corrupted.
        """
        super().__init__()
        self._exception = exception or OSError("raised for testing purposes.")
        self.corrupted = corrupted
        self.name = name
        self.type = value_type

    # pylint: disable=missing-raises-doc

    @property
    def data(self):
        """bytes: value data."""
        raise self._exception

    def get_data_as_integer(self):
        """Retrieves the data as an integer."""
        raise self._exception

    def get_data_as_multi_string(self):
        """Retrieves the data as a multi string."""
        raise self._exception

    def get_data_as_string(self):
        """Retrieves the data as a string."""
        raise self._exception


class FakeNamedPyREGFKey:
    """Fake pyregf key with named sub keys that counts linear name lookups."""

    # pylint: disable=invalid-name

    def __init__(self, offset, name, sub_key_names=None):
        """Initializes a fake pyregf key.

        Args:
          offset (int): offset of the key.
          name (str): name of the key.
          sub_key_names (Optional[list[str]]): names of the sub keys.
        """
        super().__init__()
        self.by_index_calls = 0
        self.by_name_calls = 0
        self.name = name
        self.offset = offset
        self.sub_keys = [
            FakeNamedPyREGFKey(offset + 1 + index, sub_key_name)
            for index, sub_key_name in enumerate(sub_key_names or [])
        ]

    @property
    def number_of_sub_keys(self):
        """int: number of sub keys."""
        return len(self.sub_keys)

    def get_sub_key(self, sub_key_index):
        """Retrieves a specific sub key.

        Args:
          sub_key_index (int): index of the sub key.

        Returns:
          FakeNamedPyREGFKey: sub key.
        """
        self.by_index_calls += 1
        return self.sub_keys[sub_key_index]

    def get_sub_key_by_name(self, name):
        """Retrieves a sub key by name using a linear case-insensitive scan.

        Args:
          name (str): name of the sub key.

        Returns:
          FakeNamedPyREGFKey: sub key or None if not found.
        """
        self.by_name_calls += 1
        for sub_key in self.sub_keys:
            if sub_key.name.upper() == name.upper():
                return sub_key
        return None

    def get_sub_key_by_path(self, path):
        """Retrieves a sub key by path.

        Args:
          path (str): path of the sub key.

        Returns:
          FakeNamedPyREGFKey: sub key or None if not found.
        """
        return self.get_sub_key_by_name(path)


class FakePyREGFSelectValue:
    """Fake pyregf integer value for testing."""

    # pylint: disable=invalid-name

    def __init__(self, integer):
        """Initializes a fake pyregf integer value.

        Args:
          integer (int): integer value.
        """
        super().__init__()
        self._integer = integer
        self.type = 4

    def get_data_as_integer(self):
        """Retrieves the data as an integer.

        Returns:
          int: integer value.

        Raises:
          OSError: if the value is configured to fail.
        """
        if isinstance(self._integer, Exception):
            raise self._integer
        return self._integer


class FakePyREGFSelectKey:
    """Fake pyregf Select key for testing."""

    # pylint: disable=invalid-name

    def __init__(self, values):
        """Initializes a fake pyregf Select key.

        Args:
          values (dict[str, int]): integer values per name.
        """
        super().__init__()
        self._values = values

    def get_value_by_name(self, name):
        """Retrieves a value by name.

        Args:
          name (str): name of the value.

        Returns:
          FakePyREGFSelectValue: value or None if not available.
        """
        integer = self._values.get(name, None)
        if integer is None:
            return None

        return FakePyREGFSelectValue(integer)


class REGFWinRegistryFileTest(test_lib.BaseTestCase):
    """Tests for the REGF Windows Registry file."""

    # pylint: disable=protected-access

    # TODO: add tests for _CreateKey
    # TODO: add tests for _GetKeyByPathFromFile

    def testGetKeyByPathFromFileCache(self):
        """Tests the _GetKeyByPathFromFile function caching."""
        # pylint: disable=invalid-name
        test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                calls = []
                real_regf_file = registry_file._regf_file
                original_function = real_regf_file.get_key_by_path

                class CountingFile:
                    """Wrapper that counts get_key_by_path calls."""

                    def get_key_by_path(self, path):
                        """Retrieves a key by path and records the call."""
                        calls.append(path)
                        return original_function(path)

                registry_file._regf_file = CountingFile()

                pyregf_key = registry_file._GetKeyByPathFromFile("Software")
                self.assertIsNotNone(pyregf_key)
                self.assertEqual(calls, ["Software"])

                # Case-insensitive hit on the cache, same pyregf key object.
                self.assertIs(
                    registry_file._GetKeyByPathFromFile("SOFTWARE"), pyregf_key
                )
                self.assertIs(
                    registry_file._GetKeyByPathFromFile("Software"), pyregf_key
                )
                self.assertEqual(len(calls), 1)

                # A single leading key path separator is ignored.
                self.assertIs(
                    registry_file._GetKeyByPathFromFile("\\Software"), pyregf_key
                )
                self.assertEqual(len(calls), 1)

                self.assertIsNone(registry_file._GetKeyByPathFromFile("\\\\Software"))
                self.assertEqual(len(calls), 2)

                # Missing keys are cached as well.
                self.assertIsNone(registry_file._GetKeyByPathFromFile("Bogus\\Key"))
                self.assertIsNone(registry_file._GetKeyByPathFromFile("bogus\\key"))
                self.assertEqual(len(calls), 3)

                # The wrappers are not cached, only the pyregf keys.
                registry_key1 = registry_file.GetKeyByPath("\\Software")
                registry_key2 = registry_file.GetKeyByPath("\\Software")
                self.assertIsNot(registry_key1, registry_key2)
                self.assertEqual(registry_key1.name, registry_key2.name)

                # The cache is preserved by AddVirtualKey and a virtual key takes
                # precedence over a cached missing key.
                self.assertIsNone(registry_file.GetKeyByPath("\\VirtualKey"))
                number_of_entries = len(registry_file._pyregf_key_cache)

                registry_file.AddVirtualKey("\\VirtualKey", pyregf_key)
                self.assertEqual(
                    len(registry_file._pyregf_key_cache), number_of_entries
                )
                self.assertIsNotNone(registry_file.GetKeyByPath("\\VirtualKey"))

            finally:
                registry_file._regf_file = real_regf_file
                registry_file.Close()

            # The cache is cleared by Close.
            self.assertGreater(number_of_entries, 0)
            self.assertEqual(len(registry_file._pyregf_key_cache), 0)

    def testGetKeyByPathFromFileCacheEviction(self):
        """Tests the _GetKeyByPathFromFile function cache eviction."""
        # pylint: disable=invalid-name
        pyregf_key = FakePyREGFKey()

        registry_file = regf.REGFWinRegistryFile()
        registry_file._regf_file = FakePyREGFFile({"Software": pyregf_key})
        setattr(registry_file, "_MAXIMUM_KEY_CACHE_SIZE", 3)

        # The key that is looked up repeatedly remains cached.
        for index in range(10):
            self.assertIs(registry_file._GetKeyByPathFromFile("Software"), pyregf_key)
            self.assertIsNone(registry_file._GetKeyByPathFromFile(f"Bogus{index:d}"))
            self.assertLessEqual(len(registry_file._pyregf_key_cache), 3)

        self.assertEqual(
            list(registry_file._pyregf_key_cache), ["BOGUS8", "SOFTWARE", "BOGUS9"]
        )
        self.assertEqual(registry_file._regf_file.key_paths.count("Software"), 1)

    def testGetKeyByPathFromFileCacheNonASCII(self):
        """Tests the _GetKeyByPathFromFile function caching of non-ASCII paths."""
        pyregf_key = FakePyREGFKey()

        # Look up the missing ASCII key path first.
        registry_file = regf.REGFWinRegistryFile()
        registry_file._regf_file = FakePyREGFFile({"\\Straße": pyregf_key})

        self.assertIsNone(registry_file._GetKeyByPathFromFile("\\STRASSE"))
        self.assertIs(registry_file._GetKeyByPathFromFile("\\Straße"), pyregf_key)
        self.assertEqual(len(registry_file._pyregf_key_cache), 2)

        # Repeated lookups of the same non-ASCII key path are cached.
        self.assertIs(registry_file._GetKeyByPathFromFile("\\Straße"), pyregf_key)
        self.assertEqual(registry_file._regf_file.key_paths, ["\\STRASSE", "\\Straße"])

        # Look up the non-ASCII key path first.
        registry_file = regf.REGFWinRegistryFile()
        registry_file._regf_file = FakePyREGFFile({"\\Straße": pyregf_key})

        self.assertIs(registry_file._GetKeyByPathFromFile("\\Straße"), pyregf_key)
        self.assertIsNone(registry_file._GetKeyByPathFromFile("\\STRASSE"))
        self.assertEqual(len(registry_file._pyregf_key_cache), 2)

    def testGetCurrentControlSetKey(self):
        """Tests the _GetCurrentControlSetKey function."""
        # pylint: disable=invalid-name
        registry_file = regf.REGFWinRegistryFile()

        requested_paths = []

        def GetKeyByPathFromFile(relative_key_path):
            requested_paths.append(relative_key_path)
            if relative_key_path == "\\Select":
                if select_values is None:
                    return None
                return FakePyREGFSelectKey(select_values)
            return relative_key_path

        setattr(registry_file, "_GetKeyByPathFromFile", GetKeyByPathFromFile)

        # Missing Select key.
        select_values = None
        result = registry_file._GetCurrentControlSetKey()
        self.assertIsNone(result)

        select_values = {"Current": 2, "Default": 1}
        result = registry_file._GetCurrentControlSetKey()
        self.assertEqual(result, "\\ControlSet002")

        # An invalid Current value must fall back to the Default value.
        for current_value in (0, 1000):
            select_values = {"Current": current_value, "Default": 1}
            result = registry_file._GetCurrentControlSetKey()
            self.assertEqual(result, "\\ControlSet001")

        # Fall back to the LastKnownGood value.
        select_values = {"Current": 0, "Default": 1000, "LastKnownGood": 3}
        result = registry_file._GetCurrentControlSetKey()
        self.assertEqual(result, "\\ControlSet003")

        # An unreadable Current value must fall back to Default.
        select_values = {"Current": OSError("corrupt"), "Default": 1}
        result = registry_file._GetCurrentControlSetKey()
        self.assertEqual(result, "\\ControlSet001")

        # No valid value.
        select_values = {"Current": 0, "Default": 1000}
        result = registry_file._GetCurrentControlSetKey()
        self.assertIsNone(result)

    def testAddCurrentControlSetKey(self):
        """Tests the AddCurrentControlSetKey function."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                self.assertFalse(registry_file._emulate_virtual_keys)
                registry_file.AddCurrentControlSetKey()
                self.assertTrue(registry_file._emulate_virtual_keys)

                with self.assertRaises(ValueError):
                    registry_file.AddCurrentControlSetKey()

                registry_file.AddCurrentControlSetKey(replace=True)

                registry_key = registry_file.GetKeyByPath("\\CurrentControlSet")
                self.assertIsNotNone(registry_key)

            finally:
                registry_file.Close()

        # A hive without a Select key does not enable virtual key emulation.
        ntuser_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(ntuser_path)

        ntuser_file = regf.REGFWinRegistryFile()
        with open(ntuser_path, "rb") as file_object:
            ntuser_file.Open(file_object)
            try:
                ntuser_file.AddCurrentControlSetKey()
                self.assertFalse(ntuser_file._emulate_virtual_keys)
            finally:
                ntuser_file.Close()

    def testAddCurrentControlSetKeyWithCurrentControlSet(self):
        """Tests the AddCurrentControlSetKey function with a CurrentControlSet key."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        registry_file = TestREGFWinRegistryFileWithCurrentControlSet()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                registry_file.AddCurrentControlSetKey()
                self.assertFalse(registry_file._emulate_virtual_keys)

                registry_key = registry_file.GetKeyByPath("\\CurrentControlSet")
                self.assertIsNotNone(registry_key)
                self.assertNotIsInstance(registry_key, regf.VirtualREGFWinRegistryKey)

                registry_key = registry_file.GetRootKey()
                self.assertNotIsInstance(registry_key, regf.VirtualREGFWinRegistryKey)

            finally:
                registry_file.Close()

    def testAddVirtualKey(self):
        """Tests the AddVirtualKey function."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)
            registry_file.AddCurrentControlSetKey()

            try:
                registry_key = registry_file.GetKeyByPath("\\")
                self.assertIsNotNone(registry_key)
                self.assertIsInstance(registry_key, regf.VirtualREGFWinRegistryKey)

                pyregf_key = registry_file._regf_file.get_root_key()
                registry_file.AddVirtualKey("\\VirtualKey", pyregf_key)

                with self.assertRaises(ValueError):
                    registry_file.AddVirtualKey("\\VirtualKey", pyregf_key)

                # Direct GetKeyByPath on a non-root parent must expose its virtual
                # subkeys.
                registry_file.AddVirtualKey("\\Select\\VirtualChild", pyregf_key)
                select_key = registry_file.GetKeyByPath("\\Select")
                self.assertIsInstance(select_key, regf.VirtualREGFWinRegistryKey)
                self.assertIsNotNone(select_key.GetSubkeyByName("VirtualChild"))

                # Nested virtual keys must be reachable both directly and via
                # traversal, regardless of registration order.
                control_set1_key = registry_file._regf_file.get_key_by_path(
                    "\\ControlSet001"
                )
                select_pyregf = registry_file._regf_file.get_key_by_path("\\Select")
                registry_file.AddVirtualKey("\\VirtualA", control_set1_key)
                registry_file.AddVirtualKey("\\VirtualA\\VirtualB", select_pyregf)

                virtual_a = registry_file.GetKeyByPath("\\VirtualA")
                self.assertIsNotNone(virtual_a)
                self.assertIsNotNone(virtual_a.GetSubkeyByName("VirtualB"))
                self.assertIsNotNone(virtual_a.GetSubkeyByPath("VirtualB"))
                self.assertIn(
                    "VirtualB", [subkey.name for subkey in virtual_a.GetSubkeys()]
                )

                virtual_b = registry_file.GetKeyByPath("\\VirtualA\\VirtualB")
                self.assertIsNotNone(virtual_b)
                self.assertEqual(virtual_b.name, "VirtualB")
                self.assertEqual(virtual_b.path, "\\VirtualA\\VirtualB")

                # Traversing from root through VirtualA to VirtualB also works,
                # including via GetSubkeyByPath.
                root_key = registry_file.GetRootKey()
                via_root = root_key.GetSubkeyByName("VirtualA")
                self.assertIsNotNone(via_root.GetSubkeyByName("VirtualB"))

                via_root_path = root_key.GetSubkeyByPath("\\VirtualA\\VirtualB")
                self.assertIsNotNone(via_root_path)
                self.assertEqual(via_root_path.name, "VirtualB")
                self.assertEqual(via_root_path.path, "\\VirtualA\\VirtualB")

                # Successive separators on virtual keys must return None,
                # matching physical REGF keys.
                self.assertIsNone(registry_file.GetKeyByPath("\\VirtualA\\\\"))
                self.assertIsNone(registry_file.GetKeyByPath("\\VirtualA\\\\Control"))
                self.assertIsNone(root_key.GetSubkeyByPath("\\VirtualA\\\\Control"))

            finally:
                registry_file.Close()

    def testOpenCloseClearsVirtualKeys(self):
        """Tests that Close and Open clear previously registered virtual keys."""
        system_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(system_path)

        ntuser_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(ntuser_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(system_path, "rb") as file_object:
            registry_file.Open(file_object)
            registry_file.AddCurrentControlSetKey()
            self.assertIsNotNone(registry_file.GetKeyByPath("\\CurrentControlSet"))
            registry_file.Close()

        self.assertFalse(registry_file._emulate_virtual_keys)

        with open(ntuser_path, "rb") as file_object:
            registry_file.Open(file_object)
            try:
                self.assertIsNone(registry_file.GetKeyByPath("\\CurrentControlSet"))
            finally:
                registry_file.Close()

    def testIsCorrupted(self):
        """Tests the is_corrupted property."""
        registry_file = regf.REGFWinRegistryFile()
        registry_file._regf_file = FakePyREGFFile()
        self.assertFalse(registry_file.is_corrupted)

        registry_file._regf_file = FakePyREGFFile(corrupted=True)
        self.assertTrue(registry_file.is_corrupted)

        registry_file = regf.REGFWinRegistryFile()
        self.assertFalse(registry_file.is_corrupted)

        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                self.assertFalse(registry_file.is_corrupted)

            finally:
                registry_file.Close()

    def testOpenClose(self):
        """Tests the Open and Close functions."""
        test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        # A key that was looked up before opening the file is not cached.
        self.assertIsNone(registry_file._GetKeyByPathFromFile("Software"))
        self.assertEqual(len(registry_file._pyregf_key_cache), 1)

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)
            self.assertEqual(len(registry_file._pyregf_key_cache), 0)
            self.assertIsNotNone(registry_file._GetKeyByPathFromFile("Software"))
            registry_file.Close()

    def testGetRootKey(self):
        """Tests the GetRootKey function."""
        # Test GetRootKey on NTUSER.DAT file
        test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                registry_key = registry_file.GetRootKey()
                self.assertIsNotNone(registry_key)
                self.assertIsInstance(registry_key, regf.REGFWinRegistryKey)
                self.assertEqual(registry_key.path, "\\")

            finally:
                registry_file.Close()

        # Test GetRootKey on SYSTEM file
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)
            registry_file.AddCurrentControlSetKey()

            try:
                registry_key = registry_file.GetRootKey()
                self.assertIsNotNone(registry_key)
                self.assertIsInstance(registry_key, regf.VirtualREGFWinRegistryKey)
                self.assertEqual(registry_key.path, "\\")

            finally:
                registry_file.Close()

        # Test GetRootKey on NTUSER.DAT.LOG file
        registry_file = regf.REGFWinRegistryFile()

        test_path = self._GetTestFilePath(["NTUSER.DAT.LOG"])
        self._SkipIfPathNotExists(test_path)

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                root_key = registry_file.GetRootKey()
                self.assertIsNone(root_key)

            finally:
                registry_file.Close()

    def testGetKeyByPathWithVirtualKeySegmentBoundary(self):
        """Tests the GetKeyByPath function with a virtual key path segment."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile(
            key_path_prefix="HKEY_LOCAL_MACHINE\\System"
        )

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)
            registry_file.AddCurrentControlSetKey()

            try:
                registry_key = registry_file.GetKeyByPath(
                    "\\CurrentControlSet\\Services"
                )
                self.assertIsNotNone(registry_key)
                self.assertEqual(registry_key.name, "Services")

                # The virtual key name must match a complete path segment.
                registry_key = registry_file.GetKeyByPath("\\CurrentControlSetServices")
                self.assertIsNone(registry_key)

            finally:
                registry_file.Close()

    def testGetKeyByPath(self):
        """Tests the GetKeyByPath function."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile(
            key_path_prefix="HKEY_LOCAL_MACHINE\\System"
        )

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)
            registry_file.AddCurrentControlSetKey()

            try:
                registry_key = registry_file.GetKeyByPath("\\")
                self.assertIsNotNone(registry_key)
                self.assertEqual(registry_key.name, "")
                self.assertEqual(registry_key.path, "HKEY_LOCAL_MACHINE\\System")

                # Exact prefix without a trailing separator also returns root.
                registry_key = registry_file.GetKeyByPath("HKEY_LOCAL_MACHINE\\System")
                self.assertIsNotNone(registry_key)
                self.assertEqual(registry_key.name, "")
                self.assertEqual(registry_key.path, "HKEY_LOCAL_MACHINE\\System")

                registry_key = registry_file.GetKeyByPath("\\\\")
                self.assertIsNone(registry_key)

                key_path = "HKEY_LOCAL_MACHINE\\System\\ControlSet001"
                registry_key = registry_file.GetKeyByPath(key_path)
                self.assertIsNotNone(registry_key)
                self.assertEqual(registry_key.name, "ControlSet001")
                self.assertEqual(registry_key.path, key_path)

                registry_key = registry_file.GetKeyByPath("\\ControlSet001")
                self.assertIsNotNone(registry_key)
                self.assertEqual(registry_key.name, "ControlSet001")
                self.assertEqual(
                    registry_key.path, "HKEY_LOCAL_MACHINE\\System\\ControlSet001"
                )

                registry_key = registry_file.GetKeyByPath("ControlSet001")
                self.assertIsNone(registry_key)

                # Prefix must match on a path-segment boundary.
                registry_key = registry_file.GetKeyByPath(
                    "HKEY_LOCAL_MACHINE\\SystemControlSet001"
                )
                self.assertIsNone(registry_key)

                registry_key = registry_file.GetKeyByPath("\\CurrentControlSet")
                self.assertIsNotNone(registry_key)
                self.assertEqual(registry_key.name, "CurrentControlSet")
                self.assertEqual(
                    registry_key.path, "HKEY_LOCAL_MACHINE\\System\\CurrentControlSet"
                )

                registry_key = registry_file.GetKeyByPath("\\CurrentControlSet\\Enum")
                self.assertIsNotNone(registry_key)
                self.assertEqual(registry_key.name, "Enum")
                self.assertEqual(
                    registry_key.path,
                    "HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Enum",
                )

                registry_key = registry_file.GetKeyByPath("\\Bogus")
                self.assertIsNone(registry_key)

            finally:
                registry_file.Close()

    def testRecurseKeys(self):
        """Tests the RecurseKeys function."""
        dat_test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(dat_test_path)

        log_test_path = self._GetTestFilePath(["NTUSER.DAT.LOG"])
        self._SkipIfPathNotExists(log_test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(dat_test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                registry_keys = list(registry_file.RecurseKeys())

            finally:
                registry_file.Close()

        self.assertEqual(len(registry_keys), 1597)

        registry_file = regf.REGFWinRegistryFile()

        with open(log_test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                registry_keys = list(registry_file.RecurseKeys())

            finally:
                registry_file.Close()

        self.assertEqual(len(registry_keys), 0)


class REGFWinRegistryKeyTest(test_lib.BaseTestCase):
    """Tests for the REGF Windows Registry key."""

    # pylint: disable=protected-access

    def testProperties(self):
        """Tests the properties functions."""
        test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                key_path = "\\Software"
                registry_key = registry_file.GetKeyByPath(key_path)
                self.assertIsNotNone(registry_key)
                self.assertIsNone(registry_key.class_name)
                self.assertEqual(registry_key.name, "Software")
                self.assertEqual(registry_key.number_of_subkeys, 7)
                self.assertEqual(registry_key.number_of_values, 0)
                self.assertEqual(registry_key.offset, 4372)
                self.assertEqual(registry_key.path, key_path)
                self.assertIsInstance(registry_key.is_corrupted, bool)

                self.assertIsNotNone(registry_key.last_written_time)
                timestamp = registry_key.last_written_time.timestamp
                self.assertEqual(timestamp, 131205170396534120)

                registry_key._pyregf_key = FakePyREGFKey()
                self.assertIsNotNone(registry_key.last_written_time)

                date_time_string = registry_key.last_written_time.CopyToDateTimeString()
                self.assertEqual(date_time_string, "Not set")

            finally:
                registry_file.Close()

    def testIsCorrupted(self):
        """Tests the is_corrupted property."""
        registry_key = regf.REGFWinRegistryKey(FakePyREGFKey())
        self.assertFalse(registry_key.is_corrupted)

        registry_key = regf.REGFWinRegistryKey(FakePyREGFKey(corrupted=True))
        self.assertTrue(registry_key.is_corrupted)

    def testGetSubkeyByIndex(self):
        """Tests the GetSubkeyByIndex function."""
        test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile(key_path_prefix="HKEY_CURRENT_USER")

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                registry_key = registry_file.GetRootKey()

                key_name = "AppEvents"
                sub_registry_key = registry_key.GetSubkeyByIndex(0)
                self.assertIsNotNone(sub_registry_key)
                self.assertEqual(sub_registry_key.name, key_name)

                expected_key_path = "HKEY_CURRENT_USER\\AppEvents"
                self.assertEqual(sub_registry_key.path, expected_key_path)

                with self.assertRaises(IndexError):
                    registry_key.GetSubkeyByIndex(-1)

                # Constructing REGFWinRegistryKey with default key_helper=None must
                # still support subkey lookups.
                standalone_key = regf.REGFWinRegistryKey(registry_key._pyregf_key)
                self.assertEqual(standalone_key.GetSubkeyByIndex(0).name, key_name)

            finally:
                registry_file.Close()

    def testGetSubkeyByName(self):
        """Tests the GetSubkeyByName function."""
        test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile(key_path_prefix="HKEY_CURRENT_USER")

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                registry_key = registry_file.GetRootKey()
                self.assertIsNotNone(registry_key)

                key_name = "Software"
                sub_registry_key = registry_key.GetSubkeyByName(key_name)
                self.assertIsNotNone(sub_registry_key)
                self.assertEqual(sub_registry_key.name, key_name)

                expected_key_path = "HKEY_CURRENT_USER\\Software"
                self.assertEqual(sub_registry_key.path, expected_key_path)

                key_name = "Bogus"
                sub_registry_key = registry_key.GetSubkeyByName(key_name)
                self.assertIsNone(sub_registry_key)

            finally:
                registry_file.Close()

    def testGetSubkeyByNameIndex(self):
        """Tests the GetSubkeyByName function with the subkey name index."""
        names = [f"Key{index:d}" for index in range(20)] + ["Dup", "dup"]
        pyregf_key = FakeNamedPyREGFKey(100, "Parent", names)
        key_helper = regf.REGFWinRegistryKeyHelper()
        registry_key = regf.REGFWinRegistryKey(
            pyregf_key, key_helper=key_helper, relative_key_path="\\Parent"
        )

        threshold = key_helper._subkey_name_index_cache._SUBKEY_INDEX_LOOKUP_THRESHOLD

        # The index is only built after a number of lookups by name.
        for _ in range(threshold - 1):
            self.assertIsNotNone(registry_key.GetSubkeyByName("Key3"))
        self.assertEqual(pyregf_key.by_name_calls, threshold - 1)
        self.assertEqual(
            len(key_helper._subkey_name_index_cache._subkey_name_indexes), 0
        )

        calls = pyregf_key.by_name_calls
        for name in names + ["KEY7", "key19", "Bogus", "bogus", "Key", "Key100"]:
            expected = pyregf_key.get_sub_key_by_name(name)
            pyregf_key.by_name_calls -= 1

            sub_registry_key = registry_key.GetSubkeyByName(name)
            if expected is None:
                self.assertIsNone(sub_registry_key)
            else:
                self.assertEqual(sub_registry_key.name, expected.name)
                self.assertEqual(sub_registry_key.path, f"\\Parent\\{expected.name:s}")

        # Only the lookup that built the index used the linear scan.
        self.assertLessEqual(pyregf_key.by_name_calls, calls + 1)
        self.assertEqual(
            len(key_helper._subkey_name_index_cache._subkey_name_indexes), 1
        )

        # Duplicate names resolve to the first sub key.
        self.assertEqual(registry_key.GetSubkeyByName("DUP").name, "Dup")
        self.assertEqual(registry_key.GetSubkeyByName("dup").name, "Dup")

        # Single segment paths use the index, multi segment paths do not.
        calls = pyregf_key.by_name_calls
        sub_registry_key = registry_key.GetSubkeyByPath("kEy5")
        self.assertEqual(sub_registry_key.name, "Key5")
        self.assertEqual(sub_registry_key.path, "\\Parent\\kEy5")
        self.assertIsNone(registry_key.GetSubkeyByPath("Bogus"))
        self.assertEqual(pyregf_key.by_name_calls, calls)

        # Non-ASCII names fall back to pyregf.
        registry_key.GetSubkeyByName("K\u00e9y")
        self.assertEqual(pyregf_key.by_name_calls, calls + 1)

        key_helper.ClearCaches()
        self.assertEqual(
            len(key_helper._subkey_name_index_cache._subkey_name_indexes), 0
        )

    def testGetSubkeyByNameIndexFallbacks(self):
        """Tests the subkey name index fallbacks and memory bounds."""
        # pylint: disable=invalid-name
        key_helper = regf.REGFWinRegistryKeyHelper()
        setattr(
            key_helper._subkey_name_index_cache, "_SUBKEY_INDEX_LOOKUP_THRESHOLD", 1
        )

        # Keys with few sub keys are not indexed.
        pyregf_key = FakeNamedPyREGFKey(100, "Small", ["A", "B"])
        registry_key = regf.REGFWinRegistryKey(pyregf_key, key_helper=key_helper)
        self.assertIsNotNone(registry_key.GetSubkeyByName("a"))
        self.assertIsNone(registry_key.GetSubkeyByName("c"))
        self.assertEqual(pyregf_key.by_name_calls, 2)

        # Keys with non-ASCII sub key names are not indexed.
        names = [f"Key{index:d}" for index in range(10)] + ["K\u00e9y"]
        pyregf_key = FakeNamedPyREGFKey(200, "Unicode", names)
        registry_key = regf.REGFWinRegistryKey(pyregf_key, key_helper=key_helper)
        self.assertIsNotNone(registry_key.GetSubkeyByName("key1"))
        self.assertIsNotNone(registry_key.GetSubkeyByName("key2"))
        self.assertEqual(pyregf_key.by_name_calls, 2)

        # Keys with a helper without a name index use pyregf.
        pyregf_key = FakeNamedPyREGFKey(300, "NoHelper", names)
        registry_key = regf.REGFWinRegistryKey(
            pyregf_key, key_helper=interface.WinRegistryKeyHelper()
        )
        registry_key._key_helper.CreateKey = lambda *args: args[-1]
        for _ in range(5):
            self.assertIsNotNone(registry_key.GetSubkeyByName("key1"))
        self.assertEqual(pyregf_key.by_name_calls, 5)

        # The total size of the indexes is bounded.
        key_helper.ClearCaches()
        setattr(key_helper._subkey_name_index_cache, "_MAXIMUM_SUBKEY_INDEX_NAMES", 25)
        names = [f"Key{index:d}" for index in range(10)]
        for offset in (1000, 2000, 3000, 4000):
            pyregf_key = FakeNamedPyREGFKey(offset, "Wide", names)
            registry_key = regf.REGFWinRegistryKey(pyregf_key, key_helper=key_helper)
            self.assertIsNotNone(registry_key.GetSubkeyByName("key9"))
            self.assertLessEqual(
                key_helper._subkey_name_index_cache._subkey_name_indexes_size, 25
            )

        # Only the least recently used indexes are evicted.
        name_index_cache = key_helper._subkey_name_index_cache
        self.assertEqual(
            list(name_index_cache._subkey_name_indexes), [("", 3000), ("", 4000)]
        )
        self.assertEqual(name_index_cache._subkey_name_indexes_size, 20)

        for offset in (3000, 5000):
            pyregf_key = FakeNamedPyREGFKey(offset, "Wide", names)
            registry_key = regf.REGFWinRegistryKey(pyregf_key, key_helper=key_helper)
            self.assertIsNotNone(registry_key.GetSubkeyByName("key9"))

        self.assertEqual(
            list(name_index_cache._subkey_name_indexes), [("", 3000), ("", 5000)]
        )
        self.assertEqual(name_index_cache._subkey_name_indexes_size, 20)

    def testGetSubkeyByNameIndexBounds(self):
        """Tests that the subkey name index skips small and oversized keys."""
        # pylint: disable=invalid-name
        key_helper = regf.REGFWinRegistryKeyHelper()
        name_index_cache = key_helper._subkey_name_index_cache
        setattr(name_index_cache, "_MAXIMUM_SUBKEY_INDEX_NAMES", 25)

        # Keys with few sub keys are not tracked nor indexed.
        pyregf_key = FakeNamedPyREGFKey(100, "Small", ["A", "B"])
        registry_key = regf.REGFWinRegistryKey(pyregf_key, key_helper=key_helper)
        for _ in range(5):
            self.assertIsNotNone(registry_key.GetSubkeyByName("a"))
        self.assertEqual(pyregf_key.by_name_calls, 5)
        self.assertEqual(pyregf_key.by_index_calls, 0)
        self.assertEqual(len(name_index_cache._subkey_lookup_counts), 0)
        self.assertEqual(len(name_index_cache._subkey_name_indexes), 0)

        # Keys for which the number of sub keys cannot be determined are not
        # tracked nor indexed.
        class FakeErrorPyREGFKey(FakeNamedPyREGFKey):
            """Fake pyregf key that fails to determine the number of sub keys."""

            # pylint: disable=missing-raises-doc

            @property
            def number_of_sub_keys(self):
                """int: number of sub keys."""
                raise OSError("raised for testing purposes.")

        pyregf_key = FakeErrorPyREGFKey(200, "Error")
        self.assertEqual(
            name_index_cache.GetSubkeyIndexByName("", pyregf_key, "a"), (False, None)
        )
        self.assertEqual(len(name_index_cache._subkey_lookup_counts), 0)
        self.assertEqual(len(name_index_cache._subkey_name_indexes), 0)

        # Index a wide key.
        names = [f"Key{index:d}" for index in range(10)]
        wide_pyregf_key = FakeNamedPyREGFKey(1000, "Wide", names)
        registry_key = regf.REGFWinRegistryKey(wide_pyregf_key, key_helper=key_helper)
        for _ in range(5):
            self.assertIsNotNone(registry_key.GetSubkeyByName("key9"))
        self.assertEqual(len(name_index_cache._subkey_name_indexes), 1)
        self.assertEqual(name_index_cache._subkey_name_indexes_size, 10)

        # Keys with more sub keys than the maximum are not scanned, tracked nor
        # indexed, and do not clear the indexes of other keys.
        names = [f"Key{index:d}" for index in range(30)]
        pyregf_key = FakeNamedPyREGFKey(2000, "Oversized", names)
        registry_key = regf.REGFWinRegistryKey(pyregf_key, key_helper=key_helper)
        for _ in range(5):
            self.assertIsNotNone(registry_key.GetSubkeyByName("key29"))
        self.assertEqual(pyregf_key.by_name_calls, 5)
        self.assertEqual(pyregf_key.by_index_calls, 0)
        self.assertEqual(len(name_index_cache._subkey_lookup_counts), 0)
        self.assertEqual(list(name_index_cache._subkey_name_indexes), [("", 1000)])
        self.assertEqual(name_index_cache._subkey_name_indexes_size, 10)

        # Keys that cannot be indexed count toward the size of the indexes.
        key_helper.ClearCaches()
        names = [f"Key{index:d}" for index in range(10)] + ["K\u00e9y"]
        for offset in range(3000, 3000 + 30 * 100, 100):
            pyregf_key = FakeNamedPyREGFKey(offset, "Unicode", names)
            registry_key = regf.REGFWinRegistryKey(pyregf_key, key_helper=key_helper)
            for _ in range(3):
                self.assertIsNotNone(registry_key.GetSubkeyByName("key1"))

            self.assertLessEqual(name_index_cache._subkey_name_indexes_size, 25)
            self.assertEqual(
                len(name_index_cache._subkey_name_indexes),
                name_index_cache._subkey_name_indexes_size,
            )

    def testGetSubkeyByNameIndexLookupCounts(self):
        """Tests that the number of tracked lookup counts is bounded."""
        key_helper = regf.REGFWinRegistryKeyHelper()
        name_index_cache = key_helper._subkey_name_index_cache
        setattr(name_index_cache, "_MAXIMUM_SUBKEY_LOOKUP_COUNTS", 2)

        names = [f"Key{index:d}" for index in range(10)]
        registry_keys = [
            regf.REGFWinRegistryKey(
                FakeNamedPyREGFKey(offset, "Wide", names), key_helper=key_helper
            )
            for offset in (1000, 2000, 3000)
        ]
        for registry_key in registry_keys[:2]:
            self.assertIsNotNone(registry_key.GetSubkeyByName("key1"))

        # Another lookup of a tracked key does not clear the lookup counts.
        self.assertIsNotNone(registry_keys[0].GetSubkeyByName("key1"))
        self.assertEqual(
            name_index_cache._subkey_lookup_counts, {("", 1000): 2, ("", 2000): 1}
        )

        # A lookup of a key that is not tracked clears the lookup counts.
        self.assertIsNotNone(registry_keys[2].GetSubkeyByName("key1"))
        self.assertEqual(name_index_cache._subkey_lookup_counts, {("", 3000): 1})

    def testGetSubkeyByNameIndexReadError(self):
        """Tests the subkey name index on a key with an unreadable sub key."""

        class FakeErrorPyREGFKey(FakeNamedPyREGFKey):
            """Fake pyregf key that fails to read the sub key with index 5."""

            # pylint: disable=missing-raises-doc

            def get_sub_key(self, sub_key_index):
                """Retrieves a specific sub key.

                Args:
                  sub_key_index (int): index of the sub key.

                Returns:
                  FakeNamedPyREGFKey: sub key.
                """
                if sub_key_index == 5:
                    raise OSError("raised for testing purposes.")

                return super().get_sub_key(sub_key_index)

        names = [f"Key{index:d}" for index in range(10)]
        pyregf_key = FakeErrorPyREGFKey(1000, "Wide", names)
        key_helper = regf.REGFWinRegistryKeyHelper()
        registry_key = regf.REGFWinRegistryKey(pyregf_key, key_helper=key_helper)

        for _ in range(5):
            self.assertEqual(registry_key.GetSubkeyByName("key9").name, "Key9")

        # The sub keys are only scanned once to build the index.
        self.assertEqual(pyregf_key.by_index_calls, 5)
        self.assertEqual(pyregf_key.by_name_calls, 5)

    def testGetSubkeyByNameIndexVirtualKey(self):
        """Tests the subkey name index with a virtual key of another file."""
        ntuser_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(ntuser_path)
        software_path = self._GetTestFilePath(["SOFTWARE"])
        self._SkipIfPathNotExists(software_path)
        usrclass_path = self._GetTestFilePath(["UsrClass.dat"])
        self._SkipIfPathNotExists(usrclass_path)

        registry_file = regf.REGFWinRegistryFile()
        software_file = regf.REGFWinRegistryFile()
        usrclass_file = regf.REGFWinRegistryFile()

        with (
            open(ntuser_path, "rb") as ntuser_file_object,
            open(software_path, "rb") as software_file_object,
            open(usrclass_path, "rb") as usrclass_file_object,
        ):
            registry_file.Open(ntuser_file_object)
            software_file.Open(software_file_object)
            usrclass_file.Open(usrclass_file_object)

            try:
                name_index_cache = registry_file._key_helper._subkey_name_index_cache
                software_key = software_file.GetRootKey()
                usrclass_key = usrclass_file.GetRootKey()

                # The name indexes are built in the order of the key paths.
                for key_paths in (("", "Software\\Classes"), ("Software\\Classes", "")):
                    registry_file.AddVirtualKey(
                        "\\Software\\Classes", usrclass_key._pyregf_key, replace=True
                    )
                    self.assertEqual(len(name_index_cache._subkey_name_indexes), 0)

                    for key_path in key_paths:
                        registry_key = registry_file.GetKeyByPath(key_path)
                        self.assertEqual(registry_key.offset, 4132)
                        for _ in range(3):
                            self.assertIsNone(registry_key.GetSubkeyByName("Bogus"))
                    self.assertEqual(len(name_index_cache._subkey_name_indexes), 2)

                    root_key = registry_file.GetKeyByPath("")
                    self.assertEqual(
                        root_key.GetSubkeyByName("Software").name, "Software"
                    )
                    self.assertIsNone(root_key.GetSubkeyByName(".3gp"))
                    self.assertIsNone(root_key.GetSubkeyByName("Local Settings"))

                    classes_key = registry_file.GetKeyByPath("Software\\Classes")
                    self.assertEqual(classes_key.GetSubkeyByName(".3gp").name, ".3gp")
                    self.assertIsNone(classes_key.GetSubkeyByName("Software"))

                    # The virtual key shares its index when reached via its parent.
                    registry_key = root_key.GetSubkeyByName("Software")
                    classes_key = registry_key.GetSubkeyByName("Classes")
                    self.assertEqual(classes_key.GetSubkeyByName(".3gp").name, ".3gp")
                    self.assertEqual(len(name_index_cache._subkey_name_indexes), 2)

                # Replacing the virtual key does not use the index of the previous key.
                registry_file.AddVirtualKey(
                    "\\Software\\Classes", software_key._pyregf_key, replace=True
                )
                classes_key = registry_file.GetKeyByPath("Software\\Classes")
                self.assertEqual(classes_key.offset, 4132)
                self.assertEqual(
                    classes_key.GetSubkeyByName("Microsoft").name, "Microsoft"
                )
                self.assertIsNone(classes_key.GetSubkeyByName(".3gp"))

            finally:
                registry_file.Close()
                software_file.Close()
                usrclass_file.Close()

    def testGetSubkeyByNameIndexVirtualKeyDescendants(self):
        """Tests the subkey name index with keys below a virtual key."""
        key_helper = regf.REGFWinRegistryKeyHelper()

        # Keys that originate from different files can have the same offset.
        registry_keys = []
        for relative_key_path, prefix in (
            ("\\Environment", "Value"),
            ("\\Software\\Classes\\CLSID", "Class"),
        ):
            names = [f"{prefix:s}{index:d}" for index in range(10)]
            pyregf_key = FakeNamedPyREGFKey(8192, "Key", names)
            registry_keys.append(
                regf.REGFWinRegistryKey(
                    pyregf_key,
                    key_helper=key_helper,
                    relative_key_path=relative_key_path,
                )
            )

        for registry_key in registry_keys:
            for _ in range(3):
                self.assertIsNone(registry_key.GetSubkeyByName("Bogus"))

        name_index_cache = key_helper._subkey_name_index_cache
        self.assertEqual(len(name_index_cache._subkey_name_indexes), 2)

        self.assertEqual(registry_keys[0].GetSubkeyByName("value5").name, "Value5")
        self.assertIsNone(registry_keys[0].GetSubkeyByName("class5"))
        self.assertEqual(registry_keys[1].GetSubkeyByName("class5").name, "Class5")
        self.assertIsNone(registry_keys[1].GetSubkeyByName("value5"))

    def testGetSubkeyByNameIndexReplacedVirtualKey(self):
        """Tests the subkey name index after a virtual key was replaced."""
        key_helper = regf.REGFWinRegistryKeyHelper()

        for prefix in ("Old", "New"):
            names = [f"{prefix:s}{index:d}" for index in range(10)]
            key_helper.AddVirtualKey(
                "\\Virtual", FakeNamedPyREGFKey(1000, "Key", names), replace=True
            )
            registry_key = key_helper.GetKeyByPath("", "Virtual")
            for _ in range(3):
                sub_registry_key = registry_key.GetSubkeyByName(f"{prefix:s}5")
                self.assertEqual(sub_registry_key.name, f"{prefix:s}5")

        self.assertIsNone(registry_key.GetSubkeyByName("Old5"))

    def testGetSubkeyByNameIndexFile(self):
        """Tests the subkey name index against pyregf on a wide key."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                registry_key = registry_file.GetKeyByPath("\\ControlSet001\\Services")
                self.assertIsNotNone(registry_key)

                names = [subkey.name for subkey in registry_key.GetSubkeys()]
                self.assertGreater(len(names), 100)

                pyregf_key = registry_key._pyregf_key
                for name in names + [name.lower() for name in names] + ["Bogus"]:
                    expected = pyregf_key.get_sub_key_by_name(name)
                    for function in (
                        registry_key.GetSubkeyByName,
                        registry_key.GetSubkeyByPath,
                    ):
                        sub_registry_key = function(name)
                        if expected is None:
                            self.assertIsNone(sub_registry_key)
                        else:
                            self.assertEqual(sub_registry_key.name, expected.name)
                            self.assertEqual(sub_registry_key.offset, expected.offset)

                name_index_cache = registry_file._key_helper._subkey_name_index_cache
                self.assertEqual(len(name_index_cache._subkey_name_indexes), 1)

            finally:
                registry_file.Close()

            name_index_cache = registry_file._key_helper._subkey_name_index_cache
            self.assertEqual(len(name_index_cache._subkey_name_indexes), 0)

    def testGetSubkeyByPath(self):
        """Tests the GetSubkeyByPath function."""

        class FakeErrorPyREGFKey(FakeNamedPyREGFKey):
            """Fake pyregf key that fails to retrieve a sub key by name."""

            # pylint: disable=missing-raises-doc,unused-argument

            def get_sub_key_by_name(self, name):
                """Retrieves a sub key by name.

                Args:
                  name (str): name of the sub key.
                """
                raise OSError("raised for testing purposes.")

        test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile(key_path_prefix="HKEY_CURRENT_USER")

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                registry_key = registry_file.GetRootKey()

                key_path = "Software\\Microsoft"
                sub_registry_key = registry_key.GetSubkeyByPath(key_path)
                self.assertIsNotNone(sub_registry_key)
                self.assertEqual(sub_registry_key.name, "Microsoft")

                expected_key_path = "HKEY_CURRENT_USER\\Software\\Microsoft"
                self.assertEqual(sub_registry_key.path, expected_key_path)

                key_path = "Software\\Bogus"
                sub_registry_key = registry_key.GetSubkeyByPath(key_path)
                self.assertIsNone(sub_registry_key)

                # Successive separators must return None.
                self.assertIsNone(registry_key.GetSubkeyByPath("Software\\\\Microsoft"))

                # OSError from pyregf must return None.
                failing_key = regf.REGFWinRegistryKey(FakePyREGFKey())
                self.assertIsNone(failing_key.GetSubkeyByPath("Software\\Microsoft"))

                failing_key = regf.REGFWinRegistryKey(FakeErrorPyREGFKey(100, "Error"))
                self.assertIsNone(failing_key.GetSubkeyByPath("Software"))

            finally:
                registry_file.Close()

    def testGetSubkeys(self):
        """Tests the GetSubkeys function."""
        test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                key_path = "\\Software"
                registry_key = registry_file.GetKeyByPath(key_path)
                self.assertIsNotNone(registry_key)

                sub_registry_keys = list(registry_key.GetSubkeys())
                self.assertEqual(len(sub_registry_keys), 7)

            finally:
                registry_file.Close()

    def testGetValueByName(self):
        """Tests the GetValueByName function."""
        test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                registry_key = registry_file.GetKeyByPath("\\Console")
                self.assertIsNotNone(registry_key)

                value_name = "ColorTable14"
                registry_value = registry_key.GetValueByName(value_name)
                self.assertIsNotNone(registry_value)
                self.assertEqual(registry_value.name, value_name)

                value_name = "Bogus"
                registry_value = registry_key.GetValueByName(value_name)
                self.assertIsNone(registry_value)

                # Test retrieving the default (or nameless) value.
                registry_key = registry_file.GetKeyByPath(
                    "\\AppEvents\\EventLabels\\.Default"
                )
                self.assertIsNotNone(registry_key)

                registry_value = registry_key.GetValueByName("")
                self.assertIsNotNone(registry_value)
                self.assertIsNone(registry_value.name)

            finally:
                registry_file.Close()

    def testGetValues(self):
        """Tests the GetValues function."""
        test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                key_path = "\\Console"
                registry_key = registry_file.GetKeyByPath(key_path)
                self.assertIsNotNone(registry_key)

                values = list(registry_key.GetValues())
                self.assertEqual(len(values), 37)

            finally:
                registry_file.Close()

    def testRecurseKeys(self):
        """Tests the RecurseKeys function."""
        test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                key_path = "\\Software"
                registry_key = registry_file.GetKeyByPath(key_path)
                self.assertIsNotNone(registry_key)

                registry_keys = list(registry_key.RecurseKeys())

            finally:
                registry_file.Close()

        self.assertEqual(len(registry_keys), 1219)


class VirtualREGFWinRegistryKeyTest(test_lib.BaseTestCase):
    """Tests for the virtual REGF Windows Registry key."""

    # pylint: disable=protected-access

    def testGetVirtualSubKeyByName(self):
        """Tests the _GetVirtualSubKeyByName function."""
        root_key = FakePyREGFKey()
        child_key = FakePyREGFKey()
        virtual_key = regf.VirtualREGFWinRegistryKey("Root", root_key)
        virtual_key.AddVirtualSubKey("VirtualSub", child_key)

        name, subkey = virtual_key._GetVirtualSubKeyByName("virtualsub")
        self.assertEqual(name, "VirtualSub")
        self.assertIs(subkey, child_key)

        name, subkey = virtual_key._GetVirtualSubKeyByName("Missing")
        self.assertIsNone(name)
        self.assertIsNone(subkey)

    def testAddVirtualSubKey(self):
        """Tests the AddVirtualSubKey function."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)
            registry_file.AddCurrentControlSetKey()

            try:
                registry_key = registry_file.GetKeyByPath("\\")
                self.assertIsNotNone(registry_key)
                self.assertIsInstance(registry_key, regf.VirtualREGFWinRegistryKey)

                sub_pyregf_key = registry_file._regf_file.get_key_by_path(
                    "\\ControlSet001"
                )
                registry_key.AddVirtualSubKey("VirtualSubKey", sub_pyregf_key)

                with self.assertRaises(ValueError):
                    registry_key.AddVirtualSubKey("VirtualSubKey", sub_pyregf_key)

                # Shadowing an existing physical subkey must not duplicate it or
                # inflate number_of_subkeys.
                expected_count = registry_key.number_of_subkeys
                registry_key.AddVirtualSubKey("Select", sub_pyregf_key)
                self.assertEqual(registry_key.number_of_subkeys, expected_count)

                subkey_names = [subkey.name for subkey in registry_key.GetSubkeys()]
                self.assertEqual(len(subkey_names), expected_count)
                self.assertEqual(subkey_names.count("Select"), 1)
                for index, expected_name in enumerate(subkey_names):
                    self.assertEqual(
                        registry_key.GetSubkeyByIndex(index).name, expected_name
                    )

            finally:
                registry_file.Close()

    def testGetSubkeyByIndex(self):
        """Tests the GetSubkeyByIndex function."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)
            registry_file.AddCurrentControlSetKey()

            try:
                key_path = "\\"
                registry_key = registry_file.GetKeyByPath(key_path)
                self.assertIsNotNone(registry_key)
                self.assertEqual(registry_key.path, key_path)
                self.assertIsInstance(registry_key, regf.VirtualREGFWinRegistryKey)

                self.assertEqual(registry_key.number_of_subkeys, 9)

                sub_registry_key = registry_key.GetSubkeyByIndex(0)
                self.assertIsNotNone(sub_registry_key)
                self.assertEqual(sub_registry_key.name, "ControlSet001")
                self.assertIsInstance(sub_registry_key, regf.REGFWinRegistryKey)

                sub_registry_key = registry_key.GetSubkeyByIndex(8)
                self.assertIsNotNone(sub_registry_key)
                self.assertEqual(sub_registry_key.name, "CurrentControlSet")
                self.assertIsInstance(sub_registry_key, regf.VirtualREGFWinRegistryKey)

                self.assertEqual(sub_registry_key.number_of_subkeys, 5)

                with self.assertRaises(IndexError):
                    registry_key.GetSubkeyByIndex(9)

            finally:
                registry_file.Close()

    def testGetSubkeyByName(self):
        """Tests the GetSubkeyByName function."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)
            registry_file.AddCurrentControlSetKey()

            try:
                key_path = "\\"
                registry_key = registry_file.GetKeyByPath(key_path)
                self.assertIsNotNone(registry_key)
                self.assertEqual(registry_key.path, key_path)
                self.assertIsInstance(registry_key, regf.VirtualREGFWinRegistryKey)

                self.assertEqual(registry_key.number_of_subkeys, 9)

                sub_registry_key = registry_key.GetSubkeyByName("ControlSet001")
                self.assertIsNotNone(sub_registry_key)
                self.assertEqual(sub_registry_key.name, "ControlSet001")
                self.assertIsInstance(sub_registry_key, regf.REGFWinRegistryKey)

                sub_registry_key = registry_key.GetSubkeyByName("CurrentControlSet")
                self.assertIsNotNone(sub_registry_key)
                self.assertEqual(sub_registry_key.name, "CurrentControlSet")
                self.assertIsInstance(sub_registry_key, regf.VirtualREGFWinRegistryKey)

                self.assertEqual(sub_registry_key.number_of_subkeys, 5)

                # Ensure the virtual CurrentControlSet key does not return another copy
                # of itself.
                test_registry_key = sub_registry_key.GetSubkeyByName(
                    "CurrentControlSet"
                )
                self.assertIsNone(test_registry_key)

            finally:
                registry_file.Close()

    def testGetSubkeyByPath(self):
        """Tests the GetSubkeyByPath function."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)
            registry_file.AddCurrentControlSetKey()

            try:
                key_path = "\\"
                registry_key = registry_file.GetKeyByPath(key_path)
                self.assertIsNotNone(registry_key)
                self.assertEqual(registry_key.path, key_path)
                self.assertIsInstance(registry_key, regf.VirtualREGFWinRegistryKey)

                self.assertEqual(registry_key.number_of_subkeys, 9)

                sub_registry_key = registry_key.GetSubkeyByPath("\\ControlSet001")
                self.assertIsNotNone(sub_registry_key)
                self.assertEqual(sub_registry_key.name, "ControlSet001")
                self.assertIsInstance(sub_registry_key, regf.REGFWinRegistryKey)

                sub_registry_key = registry_key.GetSubkeyByPath("\\ControlSet001\\Enum")
                self.assertIsNotNone(sub_registry_key)
                self.assertEqual(sub_registry_key.name, "Enum")
                self.assertEqual(sub_registry_key.path, "\\ControlSet001\\Enum")
                self.assertIsInstance(sub_registry_key, regf.REGFWinRegistryKey)

                sub_registry_key = registry_key.GetSubkeyByPath("\\CurrentControlSet")
                self.assertIsNotNone(sub_registry_key)
                self.assertEqual(sub_registry_key.name, "CurrentControlSet")
                self.assertIsInstance(sub_registry_key, regf.VirtualREGFWinRegistryKey)

                # Trailing backslash on a virtual key must still resolve it.
                sub_registry_key = registry_key.GetSubkeyByPath("\\CurrentControlSet\\")
                self.assertIsNotNone(sub_registry_key)
                self.assertEqual(sub_registry_key.name, "CurrentControlSet")

                # Empty path returns None.
                self.assertIsNone(registry_key.GetSubkeyByPath(""))

                # OSError from a virtual subkey returns None.
                registry_key.AddVirtualSubKey("FailingVirtual", FakePyREGFKey())
                self.assertIsNone(registry_key.GetSubkeyByPath("\\FailingVirtual\\Sub"))

                sub_registry_key = registry_key.GetSubkeyByPath(
                    "\\CurrentControlSet\\Enum"
                )
                self.assertIsNotNone(sub_registry_key)
                self.assertEqual(sub_registry_key.name, "Enum")
                self.assertEqual(sub_registry_key.path, "\\CurrentControlSet\\Enum")
                self.assertIsInstance(sub_registry_key, regf.REGFWinRegistryKey)

            finally:
                registry_file.Close()

    def testGetSubkeys(self):
        """Tests the GetSubkeys function."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)
            registry_file.AddCurrentControlSetKey()

            try:
                key_path = "\\"
                registry_key = registry_file.GetKeyByPath(key_path)
                self.assertIsNotNone(registry_key)
                self.assertEqual(registry_key.path, key_path)
                self.assertIsInstance(registry_key, regf.VirtualREGFWinRegistryKey)

                self.assertEqual(registry_key.number_of_subkeys, 9)

                expected_subkey_names = [
                    "ControlSet001",
                    "DriverDatabase",
                    "HardwareConfig",
                    "MountedDevices",
                    "RNG",
                    "Select",
                    "Setup",
                    "WPA",
                    "CurrentControlSet",
                ]

                subkey_names = [subkey.name for subkey in registry_key.GetSubkeys()]
                self.assertEqual(subkey_names, expected_subkey_names)

                sub_registry_key = registry_key.GetSubkeyByPath("\\CurrentControlSet")
                self.assertIsNotNone(sub_registry_key)

                self.assertEqual(sub_registry_key.number_of_subkeys, 5)

                expected_subkey_names = [
                    "Control",
                    "Enum",
                    "Hardware Profiles",
                    "Policies",
                    "Services",
                ]

                subkey_names = [subkey.name for subkey in sub_registry_key.GetSubkeys()]
                self.assertEqual(subkey_names, expected_subkey_names)

            finally:
                registry_file.Close()


class REGFWinRegistryKeyHelperTest(test_lib.BaseTestCase):
    """Tests for the REGF Windows Registry key helper."""

    # pylint: disable=protected-access

    def testAddVirtualKey(self):
        """Tests the AddVirtualKey function."""
        key_helper = regf.REGFWinRegistryKeyHelper()
        first_key = FakePyREGFKey()
        second_key = FakePyREGFKey()
        replacement_key = FakePyREGFKey()

        with self.assertRaises(ValueError):
            key_helper.AddVirtualKey("NoLeadingSeparator", first_key)

        with self.assertRaises(ValueError):
            key_helper.AddVirtualKey("\\TrailingSeparator\\", first_key)

        with self.assertRaises(ValueError):
            key_helper.AddVirtualKey("\\", first_key)

        key_helper.AddVirtualKey("\\First", first_key)
        key_helper.AddVirtualKey("\\Second", second_key)

        with self.assertRaises(ValueError):
            key_helper.AddVirtualKey("\\Second", replacement_key)

        key_helper.AddVirtualKey("\\Second", replacement_key, replace=True)
        resolved = key_helper.GetKeyByPath("", "Second")
        self.assertIsNotNone(resolved)
        self.assertIs(resolved._pyregf_key, replacement_key)

    def testCreateKey(self):
        """Tests the CreateKey function."""

        class CountingPath(str):
            """String that counts upper() calls."""

            upper_calls = 0

            def upper(self):
                """Upper-cases the string and counts the call."""
                CountingPath.upper_calls += 1
                return super().upper()

        key_helper = regf.REGFWinRegistryKeyHelper()

        self.assertIsNone(key_helper.CreateKey("HKLM", "\\Software", None))

        # Without virtual keys the relative path is not upper-cased.
        relative_key_path = CountingPath("\\Software")
        registry_key = key_helper.CreateKey("HKLM", relative_key_path, FakePyREGFKey())
        self.assertIsInstance(registry_key, regf.REGFWinRegistryKey)
        self.assertNotIsInstance(registry_key, regf.VirtualREGFWinRegistryKey)
        self.assertEqual(CountingPath.upper_calls, 0)

        # With virtual keys the relative path is looked up case insensitively.
        key_helper.AddVirtualKey("\\Software\\Virtual", FakePyREGFKey())

        registry_key = key_helper.CreateKey(
            "HKLM", CountingPath("\\SOFTWARE"), FakePyREGFKey()
        )
        self.assertIsInstance(registry_key, regf.VirtualREGFWinRegistryKey)
        self.assertEqual(CountingPath.upper_calls, 1)

        registry_key = key_helper.CreateKey("HKLM", "\\Other", FakePyREGFKey())
        self.assertNotIsInstance(registry_key, regf.VirtualREGFWinRegistryKey)


class REGFWinRegistryValueTest(test_lib.BaseTestCase):
    """Tests for the REGF Windows Registry value."""

    # pylint: disable=protected-access

    def testProperties(self):
        """Tests the properties functions on a NTUSER.DAT file."""
        test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                registry_key = registry_file.GetKeyByPath("\\Console")
                self.assertIsNotNone(registry_key)

                value_name = "ColorTable14"
                registry_value = registry_key.GetValueByName(value_name)
                expected_data = b"\xff\xff\x00\x00"

                self.assertIsNotNone(registry_value)
                self.assertEqual(registry_value.data_type, 4)
                self.assertEqual(registry_value.data_type_string, "REG_DWORD_LE")
                self.assertEqual(registry_value.GetDataAsObject(), 65535)
                self.assertEqual(registry_value.name, value_name)
                self.assertEqual(registry_value.offset, 105212)
                self.assertIsInstance(registry_value.is_corrupted, bool)
                self.assertEqual(registry_value.data, expected_data)

                registry_key = registry_file.GetKeyByPath(
                    "\\AppEvents\\EventLabels\\CriticalBatteryAlarm"
                )
                self.assertIsNotNone(registry_key)

                value_name = "DispFileName"
                registry_value = registry_key.GetValueByName(value_name)
                expected_data = (
                    b"@\x00m\x00m\x00r\x00e\x00s\x00.\x00d\x00l\x00l\x00,\x00-\x005"
                    b"\x008\x002\x007\x00\x00\x00"
                )

                self.assertIsNotNone(registry_value)
                self.assertEqual(registry_value.data_type, 1)
                self.assertEqual(registry_value.data_type_string, "REG_SZ")
                self.assertEqual(registry_value.GetDataAsObject(), "@mmres.dll,-5827")
                self.assertEqual(registry_value.name, value_name)
                self.assertEqual(registry_value.offset, 62028)
                self.assertEqual(registry_value.data, expected_data)

                registry_key = registry_file.GetKeyByPath("\\Control Panel\\Appearance")
                self.assertIsNotNone(registry_key)

                value_name = "SchemeLangID"
                registry_value = registry_key.GetValueByName(value_name)
                expected_data = b"\x00\x00"

                self.assertIsNotNone(registry_value)
                self.assertEqual(registry_value.data_type, 3)
                self.assertEqual(registry_value.data_type_string, "REG_BINARY")
                self.assertEqual(registry_value.GetDataAsObject(), expected_data)
                self.assertEqual(registry_value.name, value_name)
                self.assertEqual(registry_value.offset, 46468)
                self.assertEqual(registry_value.data, expected_data)

                registry_value._pyregf_value = FakePyREGFValue()
                with self.assertRaises(errors.WinRegistryValueError):
                    _ = registry_value.data

                registry_value._pyregf_value = FakePyREGFValue(name=None)
                with self.assertRaises(errors.WinRegistryValueError):
                    _ = registry_value.data

            finally:
                registry_file.Close()

    def testIsCorrupted(self):
        """Tests the is_corrupted property."""
        registry_value = regf.REGFWinRegistryValue(FakePyREGFValue())
        self.assertFalse(registry_value.is_corrupted)

        registry_value = regf.REGFWinRegistryValue(FakePyREGFValue(corrupted=True))
        self.assertTrue(registry_value.is_corrupted)

    def testGetDataAsObject(self):
        """Tests the GetDataAsObject function."""
        test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(test_path)

        registry_file = regf.REGFWinRegistryFile()

        with open(test_path, "rb") as file_object:
            registry_file.Open(file_object)

            try:
                registry_key = registry_file.GetKeyByPath("\\Console")
                self.assertIsNotNone(registry_key)

                registry_value = registry_key.GetValueByName("ColorTable14")
                self.assertIsNotNone(registry_value)

                data_object = registry_value.GetDataAsObject()
                self.assertEqual(data_object, 65535)

                registry_value._pyregf_value = FakePyREGFValue(
                    value_type=definitions.REG_SZ
                )
                with self.assertRaises(errors.WinRegistryValueError):
                    registry_value.GetDataAsObject()

                registry_value._pyregf_value = FakePyREGFValue(
                    value_type=definitions.REG_DWORD_LE
                )
                with self.assertRaises(errors.WinRegistryValueError):
                    registry_value.GetDataAsObject()

                registry_value._pyregf_value = FakePyREGFValue(
                    exception=OverflowError("overflow for testing"),
                    value_type=definitions.REG_QWORD,
                )
                with self.assertRaises(errors.WinRegistryValueError):
                    registry_value.GetDataAsObject()

                registry_value._pyregf_value = FakePyREGFValue(
                    value_type=definitions.REG_MULTI_SZ
                )
                with self.assertRaises(errors.WinRegistryValueError):
                    registry_value.GetDataAsObject()

                registry_value._pyregf_value = FakePyREGFValue(
                    name=None, value_type=definitions.REG_BINARY
                )
                with self.assertRaises(errors.WinRegistryValueError):
                    registry_value.GetDataAsObject()

                # Test REG_MULTI_SZ without additional empty string.
                registry_key = registry_file.GetKeyByPath(
                    "\\Control Panel\\International\\User Profile"
                )
                self.assertIsNotNone(registry_key)

                registry_value = registry_key.GetValueByName("Languages")
                self.assertIsNotNone(registry_value)

                data_object = registry_value.GetDataAsObject()
                self.assertEqual(len(data_object), 1)

                # Test REG_MULTI_SZ with additional empty string.
                registry_key = registry_file.GetKeyByPath(
                    "\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\"
                    "Discardable\\PostSetup\\ShellNew"
                )
                self.assertIsNotNone(registry_key)

                registry_value = registry_key.GetValueByName("Classes")
                self.assertIsNotNone(registry_value)

                data_object = registry_value.GetDataAsObject()
                self.assertEqual(len(data_object), 9)

            finally:
                registry_file.Close()

    def testGetDataAsObjectReadsTypeOnce(self):
        """Tests GetDataAsObject reads the value type once."""

        class CountingValue:
            """Fake pyregf value that counts reads of the type."""

            # pylint: disable=invalid-name

            name = "Test"

            def __init__(self, value_type):
                """Initializes a counting fake value."""
                super().__init__()
                self._value_type = value_type
                self.type_reads = 0

            @property
            def data(self):
                """bytes: value data."""
                return b"a"

            @property
            def type(self):
                """int: value type."""
                self.type_reads += 1
                return self._value_type

            def get_data_as_integer(self):
                """Retrieves the data as an integer."""
                return 1

            def get_data_as_multi_string(self):
                """Retrieves the data as a multi string."""
                return ["a"]

            def get_data_as_string(self):
                """Retrieves the data as a string."""
                return "a"

        expected_values = (
            ("REG_SZ", "a"),
            ("REG_DWORD", 1),
            ("REG_MULTI_SZ", ["a"]),
            ("REG_BINARY", b"a"),
        )
        for value_type, expected_data in expected_values:
            fake_value = CountingValue(getattr(definitions, value_type))
            registry_value = regf.REGFWinRegistryValue(fake_value)

            self.assertEqual(registry_value.GetDataAsObject(), expected_data)
            self.assertEqual(fake_value.type_reads, 1)


if __name__ == "__main__":
    unittest.main()
