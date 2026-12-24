#!/usr/bin/env python3
"""Tests for the Virtual Windows Registry key implementation."""

import unittest

from dfwinreg import fake
from dfwinreg import registry
from dfwinreg import virtual

from tests import registry as test_registry
from tests import test_lib


class TestWinRegistry:
    """Windows Registry for testing."""

    # pylint: disable=redundant-returns-doc,unused-argument

    def GetKeyByPath(self, key_path):
        """Retrieves the key for a specific path.

        Args:
          key_path (str): Windows Registry key path.

        Returns:
          WinRegistryKey: Windows Registry key or None if not available.

        Raises:
          RuntimeError: if the root key is not supported.
        """
        if key_path != "\\VirtualKey":
            return None

        return virtual.VirtualWinRegistryKey("VirtualKey", relative_key_path=key_path)


class ErrorWinRegistry:
    """Windows Registry for testing that fails."""

    # pylint: disable=redundant-returns-doc,unused-argument

    def GetKeyByPath(self, key_path):
        """Retrieves the key for a specific path.

        Args:
          key_path (str): Windows Registry key path.

        Returns:
          WinRegistryKey: Windows Registry key or None if not available.

        Raises:
          RuntimeError: if the root key is not supported.
        """
        raise RuntimeError("Not supported for testing")


class CountingWinRegistry(registry.WinRegistry):
    """Windows Registry that counts the key lookups."""

    # pylint: disable=redundant-returns-doc

    def __init__(self, *args, **kwargs):
        """Initializes the Windows Registry."""
        super().__init__(*args, **kwargs)
        self.number_of_lookups = 0

    def GetKeyByPath(self, key_path):
        """Retrieves the key for a specific path.

        Args:
          key_path (str): Windows Registry key path.

        Returns:
          WinRegistryKey: Windows Registry key or None if not available.
        """
        if key_path == "HKEY_USERS":
            self.number_of_lookups += 1
        return super().GetKeyByPath(key_path)


class VirtualWinRegistryKeyTest(test_lib.BaseTestCase):
    """Tests for a virtual Windows Registry key."""

    # pylint: disable=protected-access

    def _CreateTestKey(self):
        """Creates a virtual Windows Registry key.

        Returns:
          VirtualWinRegistryKey: virtual Windows Registry key.
        """
        registry_key = virtual.VirtualWinRegistryKey(
            "HKEY_LOCAL_MACHINE", relative_key_path="HKEY_LOCAL_MACHINE"
        )

        sub_registry_key = virtual.VirtualWinRegistryKey("System")
        registry_key.AddSubkey(sub_registry_key.name, sub_registry_key)

        sub_registry_key = virtual.VirtualWinRegistryKey("Software")
        registry_key.AddSubkey(sub_registry_key.name, sub_registry_key)

        test_registry_key = virtual.VirtualWinRegistryKey("Classes")
        sub_registry_key.AddSubkey(test_registry_key.name, test_registry_key)

        return registry_key

    def _CreateTestRegistryWithMappedFile(self):
        """Creates a Windows Registry with a mapped file.

        Returns:
          WinRegistry: Windows Registry.
        """
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        win_registry = registry.WinRegistry(
            registry_file_reader=test_registry.TestREGFWinRegistryFileReader()
        )
        win_registry.OpenAndMapFile(test_path)

        return win_registry

    def testClassName(self):
        """Tests the class_name property."""
        win_registry = self._CreateTestRegistryWithMappedFile()

        mapped_key = win_registry.GetKeyByPath("HKEY_LOCAL_MACHINE\\System")
        self.assertIsNotNone(mapped_key)
        self.assertIsNone(mapped_key.class_name)

        virtual_key = virtual.VirtualWinRegistryKey(
            "System",
            registry=win_registry,
            relative_key_path="HKEY_LOCAL_MACHINE\\System",
        )
        self.assertIsNone(virtual_key.class_name)

        win_registry = TestWinRegistry()

        virtual_key = win_registry.GetKeyByPath("\\VirtualKey")
        self.assertIsNotNone(virtual_key)
        self.assertIsNone(virtual_key.class_name)

    def testLastWrittenTime(self):
        """Tests the last_written_time property."""
        win_registry = self._CreateTestRegistryWithMappedFile()

        mapped_key = win_registry.GetKeyByPath("HKEY_LOCAL_MACHINE\\System")
        self.assertIsNotNone(mapped_key)
        self.assertIsNotNone(mapped_key.last_written_time)

        timestamp = mapped_key.last_written_time.timestamp
        self.assertEqual(timestamp, 131243722185199451)

        virtual_key = virtual.VirtualWinRegistryKey(
            "System",
            registry=win_registry,
            relative_key_path="HKEY_LOCAL_MACHINE\\System",
        )
        self.assertIsNotNone(virtual_key.last_written_time)
        self.assertEqual(virtual_key.last_written_time.timestamp, 131243722185199451)

        win_registry = TestWinRegistry()

        virtual_key = win_registry.GetKeyByPath("\\VirtualKey")
        self.assertIsNotNone(virtual_key)
        self.assertIsNone(virtual_key.last_written_time)

    def testName(self):
        """Tests the name property."""
        win_registry = self._CreateTestRegistryWithMappedFile()

        mapped_key = win_registry.GetKeyByPath("HKEY_LOCAL_MACHINE\\System")
        self.assertIsNotNone(mapped_key)
        self.assertEqual(mapped_key.name, "")

        win_registry = TestWinRegistry()

        virtual_key = win_registry.GetKeyByPath("\\VirtualKey")
        self.assertIsNotNone(virtual_key)
        self.assertEqual(virtual_key.name, "VirtualKey")

    def testNumberOfSubkeys(self):
        """Tests the number_of_subkeys property."""
        win_registry = self._CreateTestRegistryWithMappedFile()

        mapped_key = win_registry.GetKeyByPath("HKEY_LOCAL_MACHINE\\System")
        self.assertIsNotNone(mapped_key)
        self.assertEqual(mapped_key.number_of_subkeys, 9)

        win_registry = TestWinRegistry()

        virtual_key = win_registry.GetKeyByPath("\\VirtualKey")
        self.assertIsNotNone(virtual_key)
        self.assertEqual(virtual_key.number_of_subkeys, 0)

    def testNumberOfValues(self):
        """Tests the number_of_values property."""
        win_registry = self._CreateTestRegistryWithMappedFile()

        mapped_key = win_registry.GetKeyByPath("HKEY_LOCAL_MACHINE\\System")
        self.assertIsNotNone(mapped_key)
        self.assertEqual(mapped_key.number_of_values, 0)

        win_registry = TestWinRegistry()

        virtual_key = win_registry.GetKeyByPath("\\VirtualKey")
        self.assertIsNotNone(virtual_key)
        self.assertEqual(virtual_key.number_of_values, 0)

    def testOffset(self):
        """Tests the offset property."""
        win_registry = self._CreateTestRegistryWithMappedFile()

        mapped_key = win_registry.GetKeyByPath("HKEY_LOCAL_MACHINE\\System")
        self.assertIsNotNone(mapped_key)
        self.assertEqual(mapped_key.offset, 4132)

        win_registry = TestWinRegistry()

        virtual_key = win_registry.GetKeyByPath("\\VirtualKey")
        self.assertIsNotNone(virtual_key)
        self.assertIsNone(virtual_key.offset)

    def testGetKeyFromRegistry(self):
        """Tests the _GetKeyFromRegistry function."""
        registry_key = virtual.VirtualWinRegistryKey(
            "HKEY_LOCAL_MACHINE", relative_key_path="HKEY_LOCAL_MACHINE"
        )
        registry_key._GetKeyFromRegistry()

        test_win_registry = TestWinRegistry()
        registry_key = virtual.VirtualWinRegistryKey(
            "HKEY_LOCAL_MACHINE",
            relative_key_path="HKEY_LOCAL_MACHINE",
            registry=test_win_registry,
        )
        registry_key._GetKeyFromRegistry()

    def testGetKeyFromRegistryWithErrorRegistry(self):
        """Tests the _GetKeyFromRegistry function with a registry that fails."""
        test_win_registry = ErrorWinRegistry()
        registry_key = virtual.VirtualWinRegistryKey(
            "HKEY_LOCAL_MACHINE",
            relative_key_path="HKEY_LOCAL_MACHINE",
            registry=test_win_registry,
        )
        registry_key._GetKeyFromRegistry()

    def testAddSubkey(self):
        """Tests the AddSubkey function."""
        registry_key = virtual.VirtualWinRegistryKey(
            "HKEY_LOCAL_MACHINE", relative_key_path="HKEY_LOCAL_MACHINE"
        )

        sub_registry_key = virtual.VirtualWinRegistryKey(
            "System", relative_key_path="HKEY_LOCAL_MACHINE"
        )

        registry_key.AddSubkey(sub_registry_key.name, sub_registry_key)

        with self.assertRaises(KeyError):
            registry_key.AddSubkey(sub_registry_key.name, sub_registry_key)

    def testGetSubkeyByIndex(self):
        """Tests the GetSubkeyByIndex function."""
        registry_key = self._CreateTestKey()

        sub_registry_key = registry_key.GetSubkeyByIndex(0)
        self.assertIsNotNone(sub_registry_key)

        expected_key_path = "HKEY_LOCAL_MACHINE\\System"
        self.assertEqual(sub_registry_key.path, expected_key_path)

        with self.assertRaises(IndexError):
            registry_key.GetSubkeyByIndex(-1)

        win_registry = TestWinRegistry()
        virtual_key = win_registry.GetKeyByPath("\\VirtualKey")

        with self.assertRaises(IndexError):
            virtual_key.GetSubkeyByIndex(0)

    def testGetSubkeyByIndexWithMappedRegistry(self):
        """Tests the GetSubkeyByIndex function with a mapped registry."""
        win_registry = self._CreateTestRegistryWithMappedFile()

        virtual_key = virtual.VirtualWinRegistryKey(
            "System",
            registry=win_registry,
            relative_key_path="HKEY_LOCAL_MACHINE\\System",
        )

        sub_registry_key = virtual_key.GetSubkeyByIndex(0)
        self.assertIsNotNone(sub_registry_key)

        with self.assertRaises(IndexError):
            virtual_key.GetSubkeyByIndex(-1)

    def testGetSubkeyByName(self):
        """Tests the GetSubkeyByName function."""
        registry_key = self._CreateTestKey()

        sub_registry_key = registry_key.GetSubkeyByName("Software")
        self.assertIsNotNone(sub_registry_key)

        expected_key_path = "HKEY_LOCAL_MACHINE\\Software"
        self.assertEqual(sub_registry_key.path, expected_key_path)

        sub_registry_key = registry_key.GetSubkeyByName("Bogus")
        self.assertIsNone(sub_registry_key)

        win_registry = TestWinRegistry()
        virtual_key = win_registry.GetKeyByPath("\\VirtualKey")

        sub_registry_key = virtual_key.GetSubkeyByName("Bogus")
        self.assertIsNone(sub_registry_key)

    def testGetSubkeyByNameWithMappedRegistry(self):
        """Tests the GetSubkeyByName function with a mapped registry."""
        win_registry = self._CreateTestRegistryWithMappedFile()

        mapped_key = win_registry.GetKeyByPath("HKEY_LOCAL_MACHINE\\System")
        self.assertIsNotNone(mapped_key)

        sub_registry_key = mapped_key.GetSubkeyByName("ControlSet001")
        self.assertIsNotNone(sub_registry_key)

        sub_registry_key = mapped_key.GetSubkeyByName("Bogus")
        self.assertIsNone(sub_registry_key)

    def testGetSubkeyByPath(self):
        """Tests the GetSubkeyByPath function."""
        registry_key = self._CreateTestKey()

        sub_registry_key = registry_key.GetSubkeyByPath("Software\\Classes")
        self.assertIsNotNone(sub_registry_key)
        self.assertEqual(sub_registry_key.name, "Classes")

        expected_key_path = "HKEY_LOCAL_MACHINE\\Software\\Classes"
        self.assertEqual(sub_registry_key.path, expected_key_path)

        sub_registry_key = registry_key.GetSubkeyByPath("Software\\Bogus")
        self.assertIsNone(sub_registry_key)

        win_registry = TestWinRegistry()
        virtual_key = win_registry.GetKeyByPath("\\VirtualKey")

        sub_registry_key = virtual_key.GetSubkeyByPath("Software\\Bogus")
        self.assertIsNone(sub_registry_key)

    def testGetSubkeyByPathWithMappedRegistry(self):
        """Tests the GetSubkeyByPath function with a mapped registry."""
        win_registry = self._CreateTestRegistryWithMappedFile()

        virtual_key = virtual.VirtualWinRegistryKey(
            "System",
            registry=win_registry,
            relative_key_path="HKEY_LOCAL_MACHINE\\System",
        )

        sub_registry_key = virtual_key.GetSubkeyByPath("ControlSet001\\Control")
        self.assertIsNotNone(sub_registry_key)

    def testGetSubkeys(self):
        """Tests the GetSubkeys function."""
        registry_key = self._CreateTestKey()

        sub_registry_keys = list(registry_key.GetSubkeys())
        self.assertEqual(len(sub_registry_keys), 2)

        win_registry = TestWinRegistry()
        virtual_key = win_registry.GetKeyByPath("\\VirtualKey")

        sub_registry_keys = list(virtual_key.GetSubkeys())
        self.assertEqual(len(sub_registry_keys), 0)

    def testGetSubkeysWithMappedRegistry(self):
        """Tests the GetSubkeys function with a mapped registry."""
        win_registry = self._CreateTestRegistryWithMappedFile()

        mapped_key = win_registry.GetKeyByPath("HKEY_LOCAL_MACHINE\\System")
        self.assertIsNotNone(mapped_key)

        sub_registry_keys = list(mapped_key.GetSubkeys())
        self.assertEqual(len(sub_registry_keys), 9)

    def testGetValueByName(self):
        """Tests the GetValueByName function."""
        registry_key = self._CreateTestKey()

        registry_value = registry_key.GetValueByName("")
        self.assertIsNone(registry_value)

        win_registry = TestWinRegistry()
        virtual_key = win_registry.GetKeyByPath("\\VirtualKey")

        registry_value = virtual_key.GetValueByName("")
        self.assertIsNone(registry_value)

    def testGetValueByNameWithErrorRegistry(self):
        """Tests the GetValueByName function with a registry that fails."""
        test_win_registry = ErrorWinRegistry()
        registry_key = virtual.VirtualWinRegistryKey(
            "HKEY_LOCAL_MACHINE",
            relative_key_path="HKEY_LOCAL_MACHINE",
            registry=test_win_registry,
        )

        registry_value = registry_key.GetValueByName("")
        self.assertIsNone(registry_value)

    def testGetValueByNameWithMappedRegistry(self):
        """Tests the GetValueByName function with a mapped registry."""
        win_registry = self._CreateTestRegistryWithMappedFile()

        virtual_key = virtual.VirtualWinRegistryKey(
            "Select",
            registry=win_registry,
            relative_key_path="HKEY_LOCAL_MACHINE\\System\\Select",
        )

        registry_value = virtual_key.GetValueByName("Current")
        self.assertIsNotNone(registry_value)

        registry_value = virtual_key.GetValueByName("")
        self.assertIsNone(registry_value)

    def testGetValues(self):
        """Tests the GetValues function."""
        registry_key = self._CreateTestKey()

        values = list(registry_key.GetValues())
        self.assertEqual(len(values), 0)

        win_registry = TestWinRegistry()
        virtual_key = win_registry.GetKeyByPath("\\VirtualKey")

        values = list(virtual_key.GetValues())
        self.assertEqual(len(values), 0)

    def testGetValuesWithMappedRegistry(self):
        """Tests the GetValues function with a mapped registry."""
        win_registry = self._CreateTestRegistryWithMappedFile()

        virtual_key = virtual.VirtualWinRegistryKey(
            "Select",
            registry=win_registry,
            relative_key_path="HKEY_LOCAL_MACHINE\\System\\Select",
        )

        values = list(virtual_key.GetValues())
        self.assertEqual(len(values), 4)

    def testSubkeysAreWrappedLazily(self):
        """Tests that the subkeys are only added when they are needed."""
        sub_registry_key = virtual.VirtualWinRegistryKey("Sub")

        class TestRegistryKey:
            """Registry key counting subkey enumeration."""

            offset = 12
            class_name = None
            last_written_time = None
            number_of_values = 3
            number_of_enumerations = 0

            def GetSubkeys(self):
                """Retrieves the subkeys."""
                self.number_of_enumerations += 1
                yield sub_registry_key

        test_key = TestRegistryKey()

        class TestRegistry:
            """Registry returning the test key."""

            # pylint: disable=unused-argument

            def GetKeyByPath(self, key_path):
                """Retrieves the key."""
                return test_key

        virtual_key = virtual.VirtualWinRegistryKey(
            "Key", registry=TestRegistry(), relative_key_path="Key"
        )
        self.assertEqual(virtual_key.offset, 12)
        self.assertEqual(virtual_key.number_of_values, 3)
        self.assertEqual(test_key.number_of_enumerations, 0)

        self.assertEqual(virtual_key.number_of_subkeys, 1)
        self.assertEqual(test_key.number_of_enumerations, 1)
        self.assertIs(virtual_key.GetSubkeyByName("sub"), sub_registry_key)
        self.assertIs(virtual_key.GetSubkeyByIndex(0), sub_registry_key)
        self.assertEqual(test_key.number_of_enumerations, 1)

        with self.assertRaises(KeyError):
            virtual_key.AddSubkey("SUB", virtual.VirtualWinRegistryKey("SUB"))

    def _CreateFakeClassesKey(self):
        """Creates a fake HKEY_LOCAL_MACHINE\\Software\\Classes key.

        Returns:
          FakeWinRegistryKey: fake Windows Registry key.
        """
        registry_file = fake.FakeWinRegistryFile()
        registry_file.AddKeyByPath("\\Classes", fake.FakeWinRegistryKey(".txt"))
        registry_file.AddKeyByPath(
            "\\Classes\\.txt", fake.FakeWinRegistryKey("ShellNew")
        )
        registry_file.AddKeyByPath("\\Classes", fake.FakeWinRegistryKey(".doc"))
        registry_file.Open(None)
        registry_file.SetKeyPathPrefix("HKEY_LOCAL_MACHINE\\Software")

        return registry_file.GetKeyByPath("\\Classes")

    def testWithRegistryKey(self):
        """Tests a virtual key with a resolved Windows Registry key."""
        registry_file = fake.FakeWinRegistryFile()
        registry_file.AddKeyByPath("\\Classes", fake.FakeWinRegistryKey(".txt"))
        registry_file.AddKeyByPath(
            "\\Classes\\.txt", fake.FakeWinRegistryKey("ShellNew")
        )
        registry_file.Open(None)
        registry_file.SetKeyPathPrefix("HKEY_LOCAL_MACHINE\\Software")

        classes_key = registry_file.GetKeyByPath("\\Classes")
        txt_key = classes_key.GetSubkeyByName(".txt")
        self.assertEqual(txt_key.path, "HKEY_LOCAL_MACHINE\\Software\\Classes\\.txt")

        virtual_key = virtual.VirtualWinRegistryKey(
            "HKEY_CLASSES_ROOT",
            registry=registry.WinRegistry(),
            registry_key=classes_key,
            relative_key_path="HKEY_CLASSES_ROOT",
        )
        self.assertIsNone(virtual_key._registry)  # pylint: disable=protected-access
        self.assertEqual(virtual_key.path, "HKEY_CLASSES_ROOT")
        self.assertEqual(virtual_key.number_of_subkeys, 1)

        sub_registry_key = virtual_key.GetSubkeyByName(".txt")
        self.assertIsInstance(sub_registry_key, virtual.VirtualWinRegistryKey)
        self.assertEqual(sub_registry_key.name, ".txt")
        self.assertEqual(sub_registry_key.path, "HKEY_CLASSES_ROOT\\.txt")

        sub_registry_key = virtual_key.GetSubkeyByPath(".txt\\ShellNew")
        self.assertIsNotNone(sub_registry_key)
        self.assertEqual(sub_registry_key.path, "HKEY_CLASSES_ROOT\\.txt\\ShellNew")

        # The paths of the shared resolved keys are not changed.
        self.assertEqual(txt_key.path, "HKEY_LOCAL_MACHINE\\Software\\Classes\\.txt")
        self.assertEqual(
            txt_key.GetSubkeyByName("ShellNew").path,
            "HKEY_LOCAL_MACHINE\\Software\\Classes\\.txt\\ShellNew",
        )

    def testWithRegistryKeyDoesNotKeepSubkeys(self):
        """Tests that the subkeys of a resolved key are wrapped on demand."""
        # pylint: disable=protected-access
        virtual_key = virtual.VirtualWinRegistryKey(
            "HKEY_CLASSES_ROOT",
            registry_key=self._CreateFakeClassesKey(),
            relative_key_path="HKEY_CLASSES_ROOT",
        )
        self.assertEqual(virtual_key.number_of_subkeys, 2)

        sub_registry_key = virtual_key.GetSubkeyByIndex(1)
        self.assertEqual(sub_registry_key.path, "HKEY_CLASSES_ROOT\\.doc")

        with self.assertRaises(IndexError):
            virtual_key.GetSubkeyByIndex(2)

        sub_registry_key = virtual_key.GetSubkeyByName(".TXT")
        self.assertEqual(sub_registry_key.path, "HKEY_CLASSES_ROOT\\.txt")
        self.assertIsNone(virtual_key.GetSubkeyByName("Bogus"))

        sub_registry_key = virtual_key.GetSubkeyByPath(".txt\\ShellNew")
        self.assertEqual(sub_registry_key.path, "HKEY_CLASSES_ROOT\\.txt\\ShellNew")
        self.assertIsNone(virtual_key.GetSubkeyByPath("Bogus\\ShellNew"))

        registry_keys = list(virtual_key.RecurseKeys())
        self.assertEqual(
            [registry_key.path for registry_key in registry_keys],
            [
                "HKEY_CLASSES_ROOT",
                "HKEY_CLASSES_ROOT\\.txt",
                "HKEY_CLASSES_ROOT\\.txt\\ShellNew",
                "HKEY_CLASSES_ROOT\\.doc",
            ],
        )
        for registry_key in registry_keys:
            self.assertEqual(registry_key._subkeys, [])

    def testAddSubkeyWithRegistryKey(self):
        """Tests the AddSubkey function on a key with a resolved key."""
        virtual_key = virtual.VirtualWinRegistryKey(
            "HKEY_CLASSES_ROOT",
            registry_key=self._CreateFakeClassesKey(),
            relative_key_path="HKEY_CLASSES_ROOT",
        )
        virtual_key.AddSubkey("Added", virtual.VirtualWinRegistryKey("Added"))

        with self.assertRaises(KeyError):
            virtual_key.AddSubkey(".txt", virtual.VirtualWinRegistryKey(".txt"))

        self.assertEqual(virtual_key.number_of_subkeys, 3)
        self.assertEqual(
            [registry_key.path for registry_key in virtual_key.GetSubkeys()],
            [
                "HKEY_CLASSES_ROOT\\.txt",
                "HKEY_CLASSES_ROOT\\.doc",
                "HKEY_CLASSES_ROOT\\Added",
            ],
        )

    def testUnresolvedKeyIsNotResolvedAgain(self):
        """Tests that an unresolvable key is looked up once per mapping."""
        win_registry = CountingWinRegistry()
        virtual_key = win_registry.GetRootKey().GetSubkeyByName("HKEY_USERS")
        self.assertIsNotNone(virtual_key)

        win_registry.number_of_lookups = 0
        for _ in range(5):
            self.assertIsNone(virtual_key.offset)
            self.assertEqual(virtual_key.number_of_values, 0)
            self.assertEqual(virtual_key.number_of_subkeys, 0)
            self.assertEqual(list(virtual_key.GetSubkeys()), [])

        self.assertEqual(win_registry.number_of_lookups, 1)

    def testUnresolvedKeyResolvedAfterMapping(self):
        """Tests that a key is resolved when its hive is mapped later."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        win_registry = CountingWinRegistry(
            registry_file_reader=test_registry.TestREGFWinRegistryFileReader()
        )
        system_key = (
            win_registry.GetRootKey()
            .GetSubkeyByName("HKEY_LOCAL_MACHINE")
            .GetSubkeyByName("System")
        )
        self.assertIsInstance(system_key, virtual.VirtualWinRegistryKey)

        self.assertIsNone(system_key.offset)
        self.assertEqual(system_key.number_of_subkeys, 0)

        win_registry.OpenAndMapFile(test_path)

        self.assertIsNotNone(system_key.offset)
        self.assertEqual(system_key.number_of_subkeys, 9)


if __name__ == "__main__":
    unittest.main()
