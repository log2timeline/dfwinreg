#!/usr/bin/env python3
"""Tests for the Virtual Windows Registry key implementation."""

import unittest

from dfwinreg import fake
from dfwinreg import registry
from dfwinreg import virtual

from tests import registry as test_registry
from tests import test_lib


class TestCorruptedWinRegistryKey(fake.FakeWinRegistryKey):
    """Corrupted Windows Registry key for testing."""

    @property
    def is_corrupted(self):
        """bool: True if the Windows Registry key is corrupted."""
        return True


class CorruptedWinRegistry:
    """Windows Registry for testing that contains a corrupted key."""

    # pylint: disable=redundant-returns-doc,unused-argument

    def GetKeyByPath(self, key_path):
        """Retrieves the key for a specific path.

        Args:
          key_path (str): Windows Registry key path.

        Returns:
          WinRegistryKey: Windows Registry key or None if not available.
        """
        if key_path != "\\CorruptedKey":
            return None

        return TestCorruptedWinRegistryKey("CorruptedKey", relative_key_path=key_path)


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

    def testIsCorrupted(self):
        """Tests the is_corrupted property."""
        win_registry = CorruptedWinRegistry()

        virtual_key = virtual.VirtualWinRegistryKey(
            "CorruptedKey", registry=win_registry, relative_key_path="\\CorruptedKey"
        )
        self.assertTrue(virtual_key.is_corrupted)

        virtual_key = virtual.VirtualWinRegistryKey(
            "Bogus", registry=win_registry, relative_key_path="\\Bogus"
        )
        self.assertFalse(virtual_key.is_corrupted)

        win_registry = TestWinRegistry()

        virtual_key = win_registry.GetKeyByPath("\\VirtualKey")
        self.assertIsNotNone(virtual_key)
        self.assertFalse(virtual_key.is_corrupted)

    def testIsCorruptedWithMappedRegistry(self):
        """Tests the is_corrupted property with a mapped Windows Registry file."""
        win_registry = self._CreateTestRegistryWithMappedFile()

        mapped_key = win_registry.GetKeyByPath("HKEY_LOCAL_MACHINE\\System")
        self.assertIsNotNone(mapped_key)

        virtual_key = virtual.VirtualWinRegistryKey(
            "System",
            registry=win_registry,
            relative_key_path="HKEY_LOCAL_MACHINE\\System",
        )
        self.assertEqual(virtual_key.is_corrupted, mapped_key.is_corrupted)

        # Check that the property was read from the mapped key.
        self.assertIsNotNone(virtual_key._registry_key)
        self.assertEqual(virtual_key._registry_key.offset, mapped_key.offset)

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

    def testAddRegistrySubkeysCollision(self):
        """Tests _AddRegistrySubkeys replaces placeholders and keeps explicit keys."""
        resolved_key = fake.FakeWinRegistryKey("Root")
        resolved_key.AddSubkey(
            "Placeholder",
            fake.FakeWinRegistryKey(
                "Placeholder", values=[fake.FakeWinRegistryValue("FromHive")]
            ),
        )
        resolved_key.AddSubkey(
            "Explicit",
            fake.FakeWinRegistryKey(
                "Explicit", values=[fake.FakeWinRegistryValue("FromHive")]
            ),
        )
        resolved_key.AddSubkey("OnlyHive", fake.FakeWinRegistryKey("OnlyHive"))

        virtual_key = virtual.VirtualWinRegistryKey(
            "Root", relative_key_path="HKEY_LOCAL_MACHINE"
        )
        placeholder = virtual.VirtualWinRegistryKey("Placeholder")
        explicit = virtual.VirtualWinRegistryKey("Explicit")
        explicit.AddSubkey("Child", virtual.VirtualWinRegistryKey("Child"))

        virtual_key.AddSubkey("Placeholder", placeholder)
        virtual_key.AddSubkey("Explicit", explicit)

        virtual_key._registry_key = resolved_key
        virtual_key._registry_subkeys_pending = True

        subkeys = list(virtual_key.GetSubkeys())
        self.assertEqual(
            [subkey.name for subkey in subkeys],
            ["Placeholder", "Explicit", "OnlyHive"],
        )
        # Unresolved placeholder was replaced by the resolved subkey.
        self.assertIsNotNone(
            virtual_key.GetSubkeyByName("Placeholder").GetValueByName("FromHive")
        )
        # Explicitly populated subkey was preserved.
        self.assertIs(virtual_key.GetSubkeyByName("Explicit"), explicit)
        self.assertIsNotNone(
            virtual_key.GetSubkeyByName("Explicit").GetSubkeyByName("Child")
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


class MergedWinRegistryKeyTest(test_lib.BaseTestCase):
    """Tests for the merged Windows Registry key."""

    def _CreateMergedKey(self):
        """Creates a merged key with overlapping and disjoint subkeys and values.

        Returns:
          MergedWinRegistryKey: merged Windows Registry key.
        """
        primary_shared = fake.FakeWinRegistryKey(
            "Shared",
            values=[
                fake.FakeWinRegistryValue("Override", data=b"user"),
                fake.FakeWinRegistryValue("UserOnly", data=b"u"),
            ],
        )
        primary_shared.AddSubkey("UserLeaf", fake.FakeWinRegistryKey("UserLeaf"))

        primary_key = fake.FakeWinRegistryKey(
            "Classes",
            offset=100,
            values=[
                fake.FakeWinRegistryValue(None, data=b"user-default"),
                fake.FakeWinRegistryValue("SharedValue", data=b"user"),
                fake.FakeWinRegistryValue("PrimaryOnly", data=b"p"),
            ],
        )
        primary_key.AddSubkey("PrimarySub", fake.FakeWinRegistryKey("PrimarySub"))
        primary_key.AddSubkey("Shared", primary_shared)

        fallback_shared = fake.FakeWinRegistryKey(
            "shared",
            values=[
                fake.FakeWinRegistryValue("override", data=b"machine"),
                fake.FakeWinRegistryValue("MachineOnly", data=b"m"),
            ],
        )
        fallback_shared.AddSubkey("MachineLeaf", fake.FakeWinRegistryKey("MachineLeaf"))

        fallback_key = fake.FakeWinRegistryKey(
            "Classes",
            offset=200,
            values=[
                fake.FakeWinRegistryValue(None, data=b"machine-default"),
                fake.FakeWinRegistryValue("sharedvalue", data=b"machine"),
                fake.FakeWinRegistryValue("FallbackOnly", data=b"f"),
            ],
        )
        fallback_key.AddSubkey("shared", fallback_shared)
        fallback_key.AddSubkey("FallbackSub", fake.FakeWinRegistryKey("FallbackSub"))

        return virtual.MergedWinRegistryKey(primary_key, fallback_key)

    def testIsCorrupted(self):
        """Tests the is_corrupted property."""
        corrupted_key = TestCorruptedWinRegistryKey("Classes")
        registry_key = fake.FakeWinRegistryKey("Classes")

        merged_key = virtual.MergedWinRegistryKey(corrupted_key, registry_key)
        self.assertTrue(merged_key.is_corrupted)

        merged_key = virtual.MergedWinRegistryKey(registry_key, corrupted_key)
        self.assertTrue(merged_key.is_corrupted)

        merged_key = virtual.MergedWinRegistryKey(registry_key, registry_key)
        self.assertFalse(merged_key.is_corrupted)

        virtual_key = virtual.VirtualWinRegistryKey(
            "HKEY_CLASSES_ROOT",
            registry_key=virtual.MergedWinRegistryKey(registry_key, corrupted_key),
            relative_key_path="HKEY_CLASSES_ROOT",
        )
        self.assertTrue(virtual_key.is_corrupted)

    def testProperties(self):
        """Tests the properties of a merged key."""
        merged_key = self._CreateMergedKey()

        self.assertIsNone(merged_key.class_name)
        self.assertFalse(merged_key.is_corrupted)
        self.assertIsNotNone(merged_key.last_written_time)
        self.assertEqual(merged_key.name, "Classes")
        self.assertEqual(merged_key.offset, 100)
        self.assertEqual(merged_key.path, "\\")
        self.assertEqual(merged_key.number_of_subkeys, 3)
        self.assertEqual(merged_key.number_of_values, 4)

        # Path defaults to primary key path, or uses explicit prefix/relative path.
        prefixed_primary = fake.FakeWinRegistryKey(
            "Classes",
            key_path_prefix="HKEY_CURRENT_USER\\Software",
            relative_key_path="Classes",
        )
        prefixed_primary.AddSubkey("Shared", fake.FakeWinRegistryKey("Shared"))
        prefixed_fallback = fake.FakeWinRegistryKey(
            "Classes",
            key_path_prefix="HKEY_LOCAL_MACHINE\\Software",
            relative_key_path="Classes",
        )
        prefixed_fallback.AddSubkey("Shared", fake.FakeWinRegistryKey("Shared"))

        default_merged = virtual.MergedWinRegistryKey(
            prefixed_primary, prefixed_fallback
        )
        self.assertEqual(default_merged.path, "HKEY_CURRENT_USER\\Software\\Classes")
        self.assertEqual(
            default_merged.GetSubkeyByName("Shared").path,
            "HKEY_CURRENT_USER\\Software\\Classes\\Shared",
        )

        explicit_merged = virtual.MergedWinRegistryKey(
            prefixed_primary,
            prefixed_fallback,
            key_path_prefix="HKEY_CLASSES_ROOT",
            relative_key_path="",
        )
        self.assertEqual(explicit_merged.path, "HKEY_CLASSES_ROOT")
        self.assertEqual(
            explicit_merged.GetSubkeyByName("Shared").path,
            "HKEY_CLASSES_ROOT\\Shared",
        )
        self.assertEqual(
            explicit_merged.GetSubkeyByIndex(0).path,
            "HKEY_CLASSES_ROOT\\Shared",
        )
        self.assertEqual(
            [subkey.path for subkey in explicit_merged.GetSubkeys()],
            ["HKEY_CLASSES_ROOT\\Shared"],
        )

        # Fast paths when one side has no subkeys or values.
        empty_key = fake.FakeWinRegistryKey("Empty")
        populated_key = fake.FakeWinRegistryKey(
            "Populated", values=[fake.FakeWinRegistryValue("Val")]
        )
        populated_key.AddSubkey("Sub", fake.FakeWinRegistryKey("Sub"))

        primary_empty = virtual.MergedWinRegistryKey(empty_key, populated_key)
        self.assertEqual(primary_empty.number_of_subkeys, 1)
        self.assertEqual(primary_empty.number_of_values, 1)

        fallback_empty = virtual.MergedWinRegistryKey(populated_key, empty_key)
        self.assertEqual(fallback_empty.number_of_subkeys, 1)
        self.assertEqual(fallback_empty.number_of_values, 1)

    def testGetSubkeyByIndex(self):
        """Tests the GetSubkeyByIndex function."""
        merged_key = self._CreateMergedKey()

        expected_names = ["PrimarySub", "Shared", "FallbackSub"]
        for index, expected_name in enumerate(expected_names):
            subkey = merged_key.GetSubkeyByIndex(index)
            self.assertEqual(subkey.name, expected_name)

        self.assertIsInstance(
            merged_key.GetSubkeyByIndex(1), virtual.MergedWinRegistryKey
        )

        with self.assertRaises(IndexError):
            merged_key.GetSubkeyByIndex(-1)

        with self.assertRaises(IndexError):
            merged_key.GetSubkeyByIndex(3)

        # Fast paths when one side has no subkeys.
        empty_key = fake.FakeWinRegistryKey("Empty")
        populated_key = fake.FakeWinRegistryKey("Populated")
        populated_key.AddSubkey("Sub", fake.FakeWinRegistryKey("Sub"))

        primary_empty = virtual.MergedWinRegistryKey(empty_key, populated_key)
        self.assertEqual(primary_empty.GetSubkeyByIndex(0).name, "Sub")

        fallback_empty = virtual.MergedWinRegistryKey(populated_key, empty_key)
        self.assertEqual(fallback_empty.GetSubkeyByIndex(0).name, "Sub")

    def testGetSubkeyByName(self):
        """Tests the GetSubkeyByName function."""
        merged_key = self._CreateMergedKey()

        subkey = merged_key.GetSubkeyByName("primarysub")
        self.assertIsNotNone(subkey)
        self.assertEqual(subkey.name, "PrimarySub")
        self.assertNotIsInstance(subkey, virtual.MergedWinRegistryKey)

        subkey = merged_key.GetSubkeyByName("fallbacksub")
        self.assertIsNotNone(subkey)
        self.assertEqual(subkey.name, "FallbackSub")
        self.assertNotIsInstance(subkey, virtual.MergedWinRegistryKey)

        shared_subkey = merged_key.GetSubkeyByName("SHARED")
        self.assertIsInstance(shared_subkey, virtual.MergedWinRegistryKey)
        self.assertEqual(shared_subkey.name, "Shared")
        self.assertEqual(shared_subkey.GetValueByName("Override").data, b"user")
        self.assertEqual(shared_subkey.GetValueByName("UserOnly").data, b"u")
        self.assertEqual(shared_subkey.GetValueByName("MachineOnly").data, b"m")

        self.assertIsNone(merged_key.GetSubkeyByName("Bogus"))

    def testGetSubkeyByPath(self):
        """Tests the GetSubkeyByPath function."""
        merged_key = self._CreateMergedKey()

        self.assertIs(merged_key.GetSubkeyByPath(""), merged_key)
        self.assertEqual(
            merged_key.GetSubkeyByPath("Shared\\UserLeaf").name, "UserLeaf"
        )
        self.assertEqual(
            merged_key.GetSubkeyByPath("Shared\\MachineLeaf").name, "MachineLeaf"
        )
        self.assertIsNone(merged_key.GetSubkeyByPath("Shared\\Bogus"))
        self.assertIsNone(merged_key.GetSubkeyByPath("Bogus\\Leaf"))

    def testGetSubkeys(self):
        """Tests the GetSubkeys function."""
        merged_key = self._CreateMergedKey()

        subkeys = list(merged_key.GetSubkeys())
        self.assertEqual(
            [subkey.name for subkey in subkeys], ["PrimarySub", "Shared", "FallbackSub"]
        )
        self.assertIsInstance(subkeys[1], virtual.MergedWinRegistryKey)

        # Fast paths when one side has no subkeys.
        empty_key = fake.FakeWinRegistryKey("Empty")
        populated_key = fake.FakeWinRegistryKey("Populated")
        populated_key.AddSubkey("Sub", fake.FakeWinRegistryKey("Sub"))

        primary_empty = virtual.MergedWinRegistryKey(empty_key, populated_key)
        self.assertEqual(
            [subkey.name for subkey in primary_empty.GetSubkeys()], ["Sub"]
        )

        fallback_empty = virtual.MergedWinRegistryKey(populated_key, empty_key)
        self.assertEqual(
            [subkey.name for subkey in fallback_empty.GetSubkeys()], ["Sub"]
        )

    def testGetValueByName(self):
        """Tests the GetValueByName function."""
        merged_key = self._CreateMergedKey()

        self.assertEqual(merged_key.GetValueByName("").data, b"user-default")
        self.assertEqual(merged_key.GetValueByName("SHAREDVALUE").data, b"user")
        self.assertEqual(merged_key.GetValueByName("PrimaryOnly").data, b"p")
        self.assertEqual(merged_key.GetValueByName("FallbackOnly").data, b"f")
        self.assertIsNone(merged_key.GetValueByName("Bogus"))

    def testGetValues(self):
        """Tests the GetValues function."""
        merged_key = self._CreateMergedKey()

        values = list(merged_key.GetValues())
        self.assertEqual(
            [(value.name, value.data) for value in values],
            [
                (None, b"user-default"),
                ("SharedValue", b"user"),
                ("PrimaryOnly", b"p"),
                ("FallbackOnly", b"f"),
            ],
        )

        # Fast paths when one side has no values.
        empty_key = fake.FakeWinRegistryKey("Empty")
        populated_key = fake.FakeWinRegistryKey(
            "Populated", values=[fake.FakeWinRegistryValue("Val", data=b"1")]
        )

        primary_empty = virtual.MergedWinRegistryKey(empty_key, populated_key)
        self.assertEqual([value.name for value in primary_empty.GetValues()], ["Val"])

        fallback_empty = virtual.MergedWinRegistryKey(populated_key, empty_key)
        self.assertEqual([value.name for value in fallback_empty.GetValues()], ["Val"])


if __name__ == "__main__":
    unittest.main()
