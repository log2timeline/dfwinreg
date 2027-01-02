#!/usr/bin/env python3
"""Tests for the Windows Registry searcher."""

import re
import unittest

from dfwinreg import fake
from dfwinreg import interface
from dfwinreg import registry
from dfwinreg import registry_searcher

from tests import registry as test_registry
from tests import test_lib


class FindSpecTest(test_lib.BaseTestCase):
    """Tests for the find specification."""

    # pylint: disable=protected-access

    def testInitialize(self):
        """Tests the __init__ function."""
        find_spec = registry_searcher.FindSpec()
        self.assertIsNotNone(find_spec)

        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_CURRENT_USER\\Software\\Microsoft"
        )
        self.assertIsNotNone(find_spec)

        find_spec = registry_searcher.FindSpec(
            key_path=["HKEY_CURRENT_USER", "Software", "Microsoft"]
        )
        self.assertIsNotNone(find_spec)

        find_spec = registry_searcher.FindSpec(
            key_path_glob="HKEY_CURRENT_USER\\*\\Microsoft"
        )
        self.assertIsNotNone(find_spec)

        find_spec = registry_searcher.FindSpec(
            key_path_glob=["HKEY_CURRENT_USER", "*", "Microsoft"]
        )
        self.assertIsNotNone(find_spec)

        find_spec = registry_searcher.FindSpec(
            key_path_regex="HKEY_CURRENT_USER\\\\.*\\\\Microsoft"
        )
        self.assertIsNotNone(find_spec)
        self.assertEqual(find_spec._number_of_key_path_segments, 3)

        find_spec = registry_searcher.FindSpec(
            key_path_regex=["HKEY_CURRENT_USER", ".*", "Microsoft"]
        )
        self.assertIsNotNone(find_spec)

        with self.assertRaises(TypeError):
            registry_searcher.FindSpec(key_path=("bogus", 0))

        with self.assertRaises(TypeError):
            registry_searcher.FindSpec(key_path_glob=("bogus", 0))

        with self.assertRaises(TypeError):
            registry_searcher.FindSpec(key_path_regex=("bogus", 0))

        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_CURRENT_USER\\Software\\Microsoft", value_name="Test"
        )
        self.assertIsNotNone(find_spec)

        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_CURRENT_USER\\Software\\Microsoft", value_name_glob="Test*"
        )
        self.assertIsNotNone(find_spec)

        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_CURRENT_USER\\Software\\Microsoft",
            value_name_regex="Test.*",
        )
        self.assertIsNotNone(find_spec)

        with self.assertRaises(TypeError):
            registry_searcher.FindSpec(value_name=0)

        with self.assertRaises(TypeError):
            registry_searcher.FindSpec(value_name_glob=0)

        with self.assertRaises(TypeError):
            registry_searcher.FindSpec(value_name_regex=0)

        with self.assertRaises(ValueError):
            registry_searcher.FindSpec(value_name="Test", value_name_glob="Test*")

        with self.assertRaises(ValueError):
            registry_searcher.FindSpec(value_name="Test", value_name_regex="Test.*")

        with self.assertRaises(ValueError):
            registry_searcher.FindSpec(
                value_name_glob="Test*", value_name_regex="Test.*"
            )

        with self.assertRaises(ValueError):
            registry_searcher.FindSpec(value_name_glob="")

        with self.assertRaises(ValueError):
            registry_searcher.FindSpec(
                key_path="HKEY_CURRENT_USER\\Software\\Microsoft",
                key_path_glob="HKEY_CURRENT_USER\\*\\Microsoft",
            )

        with self.assertRaises(ValueError):
            registry_searcher.FindSpec(
                key_path="", key_path_glob="HKEY_CURRENT_USER\\*"
            )

    def testCheckKeyPath(self):
        """Tests the _CheckKeyPath function."""
        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_CURRENT_USER\\Software\\Microsoft"
        )

        registry_key = fake.FakeWinRegistryKey(
            "Microsoft",
            key_path_prefix="HKEY_CURRENT_USER\\Software",
            relative_key_path="Microsoft",
        )

        result = find_spec._CheckKeyPath(registry_key, 3)
        self.assertTrue(result)

        result = find_spec._CheckKeyPath(registry_key, 0)
        self.assertTrue(result)

        # Test incorrect search depth.
        result = find_spec._CheckKeyPath(registry_key, 1)
        self.assertFalse(result)

        # Test invalid search depth.
        result = find_spec._CheckKeyPath(registry_key, -1)
        self.assertFalse(result)

        result = find_spec._CheckKeyPath(registry_key, 99)
        self.assertFalse(result)

        # Test find specification with regular expression.
        find_spec = registry_searcher.FindSpec(
            key_path_regex=["HKEY_CURRENT_USER", "Software", "Microsoft"]
        )

        registry_key = fake.FakeWinRegistryKey(
            "Microsoft",
            key_path_prefix="HKEY_CURRENT_USER\\Software",
            relative_key_path="Microsoft",
        )

        result = find_spec._CheckKeyPath(registry_key, 3)
        self.assertTrue(result)

        # Test find specification with non-matching regular expression.
        find_spec = registry_searcher.FindSpec(
            key_path_regex=["HKEY_CURRENT_USER", "Software", "Bogus"]
        )

        result = find_spec._CheckKeyPath(registry_key, 3)
        self.assertFalse(result)

        # Test find specification without key_path_segments.
        find_spec._key_path_segments = None
        result = find_spec._CheckKeyPath(registry_key, 3)
        self.assertFalse(result)

        # Test find specification with invalid regular expression.
        find_spec = registry_searcher.FindSpec(
            key_path_regex=["HKEY_CURRENT_USER", "Software", "Mi(rosoft"]
        )

        registry_key = fake.FakeWinRegistryKey(
            "Microsoft",
            key_path_prefix="HKEY_CURRENT_USER\\Software",
            relative_key_path="Microsoft",
        )

        result = find_spec._CheckKeyPath(registry_key, 3)
        self.assertFalse(result)

    def testCompareWithKeyPathSegment(self):
        """Tests the _CompareWithKeyPathSegment function."""
        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_CURRENT_USER\\Software\\Microsoft"
        )

        result = find_spec._CompareWithKeyPathSegment("Microsoft", 2)
        self.assertTrue(result)

        result = find_spec._CompareWithKeyPathSegment("Microsoft", 1)
        self.assertFalse(result)

        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_CURRENT_USER\\Software\\Bogus"
        )

        result = find_spec._CompareWithKeyPathSegment("Microsoft", 2)
        self.assertFalse(result)

        # Out-of-range segment index (equal to segment count) must return False.
        result = find_spec._CompareWithKeyPathSegment("Microsoft", 3)
        self.assertFalse(result)

        # Empty key path must not raise IndexError.
        find_spec = registry_searcher.FindSpec(key_path="\\")
        result = find_spec._CompareWithKeyPathSegment("Microsoft", 0)
        self.assertFalse(result)

        for key_path in ("", []):
            find_spec = registry_searcher.FindSpec(key_path=key_path)
            result = find_spec._CompareWithKeyPathSegment("", 0)
            self.assertFalse(result)

        find_spec = registry_searcher.FindSpec(key_path_regex=[])
        result = find_spec._CompareWithKeyPathSegment("", 0)
        self.assertFalse(result)

        # Out-of-range segment index of a regular expression find specification
        # must return False.
        find_spec = registry_searcher.FindSpec(
            key_path_regex=["HKEY_CURRENT_USER", "Software", "Micro.*"]
        )
        result = find_spec._CompareWithKeyPathSegment("Microsoft", 3)
        self.assertFalse(result)

        # Test with invalid find specification.
        find_spec = registry_searcher.FindSpec(
            key_path_regex=["HKEY_CURRENT_USER", "Software", "Mi(rosoft"]
        )

        result = find_spec._CompareWithKeyPathSegment("Microsoft", 2)
        self.assertFalse(result)

    def testCompareWithKeyPathSegmentPrecompiled(self):
        """Test _CompareWithKeyPathSegment uses precompiled segments."""
        key_path_segments = ["HKEY_CURRENT_USER", "Software", "Micro.*"]

        find_spec = registry_searcher.FindSpec(key_path_regex=key_path_segments)
        compiled_segments = list(find_spec._key_path_segments)
        self.assertEqual(len(compiled_segments), 3)

        for _ in range(5):
            self.assertTrue(find_spec._CompareWithKeyPathSegment("microsoft", 2))
            self.assertFalse(find_spec._CompareWithKeyPathSegment("Other", 2))

        # The segments are compiled once and reused.
        for segment, compiled_segment in zip(
            find_spec._key_path_segments, compiled_segments
        ):
            self.assertIsInstance(segment, re.Pattern)
            self.assertIs(segment, compiled_segment)

        # The key path segments of the caller are not modified.
        self.assertEqual(
            key_path_segments, ["HKEY_CURRENT_USER", "Software", "Micro.*"]
        )

        # An invalid regular expression never matches.
        find_spec = registry_searcher.FindSpec(
            key_path_regex=["HKEY_CURRENT_USER", "Mi(rosoft"]
        )
        for _ in range(5):
            self.assertFalse(find_spec._CompareWithKeyPathSegment("Microsoft", 1))

        # The invalid regular expression is cached as None.
        self.assertIsNone(find_spec._key_path_segments[1])

        # Test with a key path that is not a regular expression.
        key_path_segments = ["HKEY_CURRENT_USER", "Software"]
        find_spec = registry_searcher.FindSpec(key_path=key_path_segments)
        self.assertTrue(find_spec._CompareWithKeyPathSegment("SOFTWARE", 1))
        self.assertEqual(key_path_segments, ["HKEY_CURRENT_USER", "Software"])

    def testAtLastKeyPathSegment(self):
        """Tests the AtLastKeyPathSegment function."""
        find_spec = registry_searcher.FindSpec()

        result = find_spec.AtLastKeyPathSegment(2)
        self.assertFalse(result)

        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_CURRENT_USER\\Software\\Microsoft"
        )

        result = find_spec.AtLastKeyPathSegment(0)
        self.assertFalse(result)

        result = find_spec.AtLastKeyPathSegment(2)
        self.assertTrue(result)

        result = find_spec.AtLastKeyPathSegment(5)
        self.assertTrue(result)

    def testAtMaximumDepth(self):
        """Tests the AtMaximumDepth function."""
        find_spec = registry_searcher.FindSpec()
        self.assertFalse(find_spec.AtMaximumDepth(0))

        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_CURRENT_USER\\Software\\Microsoft"
        )

        result = find_spec.AtMaximumDepth(1)
        self.assertFalse(result)

        result = find_spec.AtMaximumDepth(5)
        self.assertTrue(result)

    def testCompareKeyPath(self):
        """Tests the CompareKeyPath function."""
        registry_key = fake.FakeWinRegistryKey(
            "Microsoft",
            key_path_prefix="HKEY_CURRENT_USER\\Software",
            relative_key_path="Microsoft",
        )

        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_CURRENT_USER\\Software\\Microsoft"
        )

        result = find_spec.CompareKeyPath(registry_key)
        self.assertTrue(result)

        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_CURRENT_USER\\Software\\Bogus"
        )

        result = find_spec.CompareKeyPath(registry_key)
        self.assertFalse(result)

        # Test find specification without key path.
        find_spec = registry_searcher.FindSpec()

        result = find_spec.CompareKeyPath(registry_key)
        self.assertFalse(result)

        # Test find specification with more segments than the key path.
        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_CURRENT_USER\\Software\\Microsoft\\Subkey"
        )

        result = find_spec.CompareKeyPath(registry_key)
        self.assertFalse(result)

        # Test find specification with fewer segments than the key path.
        find_spec = registry_searcher.FindSpec(key_path="HKEY_CURRENT_USER\\Software")

        result = find_spec.CompareKeyPath(registry_key)
        self.assertFalse(result)

        # Test with a leading-backslash key path (standalone hive).
        unprefixed_key = fake.FakeWinRegistryKey(
            "Microsoft",
            key_path_prefix="",
            relative_key_path="\\Software\\Microsoft",
        )
        find_spec = registry_searcher.FindSpec(key_path="\\Software\\Microsoft")
        self.assertTrue(find_spec.CompareKeyPath(unprefixed_key))

    def testCompareNameWithKeyPathSegment(self):
        """Tests the CompareNameWithKeyPathSegment function."""
        registry_key = fake.FakeWinRegistryKey(
            "Microsoft",
            key_path_prefix="HKEY_CURRENT_USER\\Software",
            relative_key_path="Microsoft",
        )

        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_CURRENT_USER\\Software\\Microsoft"
        )

        result = find_spec.CompareNameWithKeyPathSegment(registry_key, 2)
        self.assertTrue(result)

        result = find_spec.CompareNameWithKeyPathSegment(registry_key, 1)
        self.assertFalse(result)

        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_CURRENT_USER\\Software\\Bogus"
        )

        result = find_spec.CompareNameWithKeyPathSegment(registry_key, 2)
        self.assertFalse(result)

    def testCompareNameWithKeyPathSegmentWithoutKeyPath(self):
        """Test CompareNameWithKeyPathSegment without a key path or key name."""
        registry_key = fake.FakeWinRegistryKey("Microsoft")
        find_spec = registry_searcher.FindSpec()
        self.assertFalse(find_spec.CompareNameWithKeyPathSegment(registry_key, 0))

        # A key name with a path separator uses the last key path segment.
        registry_key = fake.FakeWinRegistryKey(
            "Software\\Microsoft",
            key_path_prefix="HKEY_CURRENT_USER",
            relative_key_path="Software\\Microsoft",
        )
        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_CURRENT_USER\\Software\\Microsoft"
        )
        self.assertTrue(find_spec.CompareNameWithKeyPathSegment(registry_key, 2))

        # A key without a key path prefix and relative key path uses its path,
        # stripping any trailing key path separator.
        registry_key = _CustomPathWinRegistryKey("Internal")
        self.assertTrue(find_spec.CompareNameWithKeyPathSegment(registry_key, 1))
        self.assertFalse(find_spec.CompareNameWithKeyPathSegment(registry_key, 2))

        class _TrailingSeparatorPathKey(fake.FakeWinRegistryKey):
            """Fake key whose custom path ends with a separator."""

            @property
            def path(self):
                """str: Windows Registry key path."""
                return "HKEY_CURRENT_USER\\Software\\"

        trailing_key = _TrailingSeparatorPathKey("Internal")
        self.assertTrue(find_spec.CompareNameWithKeyPathSegment(trailing_key, 1))

    def testCompareValueName(self):
        """Tests the CompareValueName function."""
        registry_key = fake.FakeWinRegistryKey(
            "Microsoft",
            key_path_prefix="HKEY_CURRENT_USER\\Software",
            relative_key_path="Microsoft",
            values=[
                fake.FakeWinRegistryValue("Test"),
                fake.FakeWinRegistryValue("C:\\Windows\\notepad.exe"),
            ],
        )

        find_spec = registry_searcher.FindSpec()

        result = find_spec.CompareValueName(registry_key)
        self.assertTrue(result)

        find_spec = registry_searcher.FindSpec(value_name="TEST")

        result = find_spec.CompareValueName(registry_key)
        self.assertTrue(result)

        find_spec = registry_searcher.FindSpec(value_name="Bogus")

        result = find_spec.CompareValueName(registry_key)
        self.assertFalse(result)

        find_spec = registry_searcher.FindSpec(value_name="")

        result = find_spec.CompareValueName(registry_key)
        self.assertFalse(result)

        # Test with value_name_glob.
        find_spec = registry_searcher.FindSpec(value_name_glob="t*t")
        self.assertTrue(find_spec.CompareValueName(registry_key))

        find_spec = registry_searcher.FindSpec(value_name_glob="C:\\Windows\\*.exe")
        self.assertTrue(find_spec.CompareValueName(registry_key))

        find_spec = registry_searcher.FindSpec(value_name_glob="Bogus*")
        self.assertFalse(find_spec.CompareValueName(registry_key))

        # Test with value_name_regex.
        find_spec = registry_searcher.FindSpec(value_name_regex="t.st")
        self.assertTrue(find_spec.CompareValueName(registry_key))

        find_spec = registry_searcher.FindSpec(value_name_regex="bogus.*")
        self.assertFalse(find_spec.CompareValueName(registry_key))

        # Invalid regular expression must return False.
        find_spec = registry_searcher.FindSpec(value_name_regex="te(st")
        self.assertFalse(find_spec.CompareValueName(registry_key))

        # Key with no values.
        empty_key = fake.FakeWinRegistryKey("Empty")
        self.assertTrue(registry_searcher.FindSpec().CompareValueName(empty_key))
        self.assertFalse(
            registry_searcher.FindSpec(value_name_glob="*").CompareValueName(empty_key)
        )

        # Default (nameless) value with name None.
        default_key = fake.FakeWinRegistryKey(
            "Default", values=[fake.FakeWinRegistryValue(None)]
        )
        self.assertTrue(
            registry_searcher.FindSpec(value_name="").CompareValueName(default_key)
        )
        self.assertTrue(
            registry_searcher.FindSpec(value_name_regex="").CompareValueName(
                default_key
            )
        )
        self.assertTrue(
            registry_searcher.FindSpec(value_name_glob="*").CompareValueName(
                default_key
            )
        )

    def testGetMatchingValueNames(self):
        """Tests the GetMatchingValueNames function."""
        registry_key = fake.FakeWinRegistryKey(
            "Microsoft",
            values=[
                fake.FakeWinRegistryValue(None),
                fake.FakeWinRegistryValue("Alpha"),
                fake.FakeWinRegistryValue("AppPath"),
                fake.FakeWinRegistryValue("Beta"),
            ],
        )

        # No value filter yields all values, normalizing None to empty string.
        find_spec = registry_searcher.FindSpec()
        self.assertEqual(
            list(find_spec.GetMatchingValueNames(registry_key)),
            ["", "Alpha", "AppPath", "Beta"],
        )

        empty_key = fake.FakeWinRegistryKey("Empty")
        self.assertEqual(list(find_spec.GetMatchingValueNames(empty_key)), [])

        # Exact value name (case-insensitive) yields the stored value name.
        find_spec = registry_searcher.FindSpec(value_name="alpha")
        self.assertEqual(list(find_spec.GetMatchingValueNames(registry_key)), ["Alpha"])

        find_spec = registry_searcher.FindSpec(value_name="")
        self.assertEqual(list(find_spec.GetMatchingValueNames(registry_key)), [""])

        find_spec = registry_searcher.FindSpec(value_name="Bogus")
        self.assertEqual(list(find_spec.GetMatchingValueNames(registry_key)), [])

        # Glob pattern yields all matching values.
        find_spec = registry_searcher.FindSpec(value_name_glob="a*")
        self.assertEqual(
            list(find_spec.GetMatchingValueNames(registry_key)), ["Alpha", "AppPath"]
        )

        # Regular expression yields all matching values.
        find_spec = registry_searcher.FindSpec(value_name_regex="(alpha|beta)")
        self.assertEqual(
            list(find_spec.GetMatchingValueNames(registry_key)), ["Alpha", "Beta"]
        )

        find_spec = registry_searcher.FindSpec(value_name_regex="")
        self.assertEqual(list(find_spec.GetMatchingValueNames(registry_key)), [""])

        # Invalid regular expression yields nothing.
        find_spec = registry_searcher.FindSpec(value_name_regex="a(lpha")
        self.assertEqual(list(find_spec.GetMatchingValueNames(registry_key)), [])

    def testHasKeyPath(self):
        """Tests the HasKeyPath function."""
        find_spec = registry_searcher.FindSpec()

        result = find_spec.HasKeyPath()
        self.assertFalse(result)

        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_CURRENT_USER\\Software\\Microsoft"
        )

        result = find_spec.HasKeyPath()
        self.assertTrue(result)

    def testIsLastKeyPathSegment(self):
        """Tests the IsLastKeyPathSegment function."""
        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_CURRENT_USER\\Software\\Microsoft"
        )

        result = find_spec.IsLastKeyPathSegment(0)
        self.assertFalse(result)

        result = find_spec.IsLastKeyPathSegment(2)
        self.assertTrue(result)

        result = find_spec.IsLastKeyPathSegment(5)
        self.assertFalse(result)

    def testMatches(self):
        """Tests the Matches function."""
        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_CURRENT_USER\\Software\\Microsoft"
        )

        registry_key = fake.FakeWinRegistryKey(
            "Microsoft",
            key_path_prefix="HKEY_CURRENT_USER\\Software",
            relative_key_path="Microsoft",
        )

        result = find_spec.Matches(registry_key, 3)
        self.assertEqual(result, (True, True))

        result = find_spec.Matches(registry_key, 1)
        self.assertEqual(result, (False, False))

        result = find_spec.Matches(registry_key, 0)
        self.assertEqual(result, (False, True))

        # Test find specification without key_path_segments.
        find_spec._key_path_segments = None
        result = find_spec.Matches(registry_key, 3)
        self.assertEqual(result, (True, None))


class _CountingWinRegistry(registry.WinRegistry):
    """Windows Registry that keeps track of the key paths that are looked up.

    Attributes:
      key_paths (list[str]): key paths passed to GetKeyByPath.
    """

    def __init__(self, registry_file_reader=None):
        """Initializes the Windows Registry.

        Args:
          registry_file_reader (Optional[WinRegistryFileReader]): Windows Registry
              file reader.
        """
        super().__init__(registry_file_reader=registry_file_reader)
        self.key_paths = []

    def GetKeyByPath(self, key_path):
        """Retrieves the key for a specific path.

        Args:
          key_path (str): Windows Registry key path.

        Returns:
          WinRegistryKey: Windows Registry key or None if not available.
        """
        self.key_paths.append(key_path)
        return super().GetKeyByPath(key_path)


class _CountingWinRegistryKey(fake.FakeWinRegistryKey):
    """Fake Windows Registry key that counts builds of the key path."""

    path_builds = 0

    @property
    def path(self):
        """str: Windows Registry key path."""
        if self._path is None:
            _CountingWinRegistryKey.path_builds += 1
        return super().path


class _CustomPathWinRegistryKey(fake.FakeWinRegistryKey):
    """Fake Windows Registry key that only overrides the path property."""

    @property
    def path(self):
        """str: Windows Registry key path."""
        return "HKEY_CURRENT_USER\\Software"


class _TestWinRegistry:
    """Windows Registry stub that only provides a root key."""

    def __init__(self, root_key):
        """Initializes the Windows Registry stub."""
        super().__init__()
        self._root_key = root_key

    def GetRootKey(self):
        """Retrieves the root key."""
        return self._root_key


class WinRegistrySearcherTest(test_lib.BaseTestCase):
    """Tests for the Windows Registry searcher."""

    # pylint: disable=protected-access

    def testInitialize(self):
        """Tests the __init__ function."""
        with self.assertRaises(ValueError):
            registry_searcher.WinRegistrySearcher(None)

    def testFindInKey(self):
        """Tests the _FindInKey function."""
        root_key = fake.FakeWinRegistryKey(
            "HKEY_LOCAL_MACHINE", relative_key_path="HKEY_LOCAL_MACHINE"
        )
        expected_key_paths = ["HKEY_LOCAL_MACHINE"]
        for name_a in ("Software", "System", "Classes"):
            key_a = fake.FakeWinRegistryKey(name_a)
            root_key.AddSubkey(name_a, key_a)
            expected_key_paths.append(f"HKEY_LOCAL_MACHINE\\{name_a:s}")
            for name_b in ("Microsoft", "Vendor", "Control"):
                key_b = fake.FakeWinRegistryKey(name_b)
                key_a.AddSubkey(name_b, key_b)
                expected_key_paths.append(f"HKEY_LOCAL_MACHINE\\{name_a:s}\\{name_b:s}")
                for name_c in ("Run", "Version", "Settings"):
                    key_b.AddSubkey(name_c, fake.FakeWinRegistryKey(name_c))
                    expected_key_paths.append(
                        f"HKEY_LOCAL_MACHINE\\{name_a:s}\\{name_b:s}\\{name_c:s}"
                    )

        searcher = registry_searcher.WinRegistrySearcher(registry.WinRegistry())

        # Test without a key path.
        find_specs = [registry_searcher.FindSpec()]
        key_paths = list(searcher._FindInKey(root_key, find_specs, 0))
        self.assertEqual(len(key_paths), 40)
        self.assertEqual(key_paths, expected_key_paths)

        # Test with a key path glob.
        find_specs = [
            registry_searcher.FindSpec(
                key_path_glob="HKEY_LOCAL_MACHINE\\*\\Microsoft\\*"
            )
        ]
        key_paths = list(searcher._FindInKey(root_key, find_specs, 0))
        self.assertEqual(
            key_paths,
            [
                "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Run",
                "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Version",
                "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Settings",
                "HKEY_LOCAL_MACHINE\\System\\Microsoft\\Run",
                "HKEY_LOCAL_MACHINE\\System\\Microsoft\\Version",
                "HKEY_LOCAL_MACHINE\\System\\Microsoft\\Settings",
                "HKEY_LOCAL_MACHINE\\Classes\\Microsoft\\Run",
                "HKEY_LOCAL_MACHINE\\Classes\\Microsoft\\Version",
                "HKEY_LOCAL_MACHINE\\Classes\\Microsoft\\Settings",
            ],
        )

        # Test with a key path.
        find_specs = [
            registry_searcher.FindSpec(key_path="HKEY_LOCAL_MACHINE\\System\\Control")
        ]
        key_paths = list(searcher._FindInKey(root_key, find_specs, 0))
        self.assertEqual(key_paths, ["HKEY_LOCAL_MACHINE\\System\\Control"])

        # Test with a key path regular expression.
        find_specs = [
            registry_searcher.FindSpec(
                key_path_regex=["HKEY_LOCAL_MACHINE", "^S.*", ".*", "^R.*"]
            )
        ]
        key_paths = list(searcher._FindInKey(root_key, find_specs, 0))
        self.assertEqual(
            key_paths,
            [
                "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Run",
                "HKEY_LOCAL_MACHINE\\Software\\Vendor\\Run",
                "HKEY_LOCAL_MACHINE\\Software\\Control\\Run",
                "HKEY_LOCAL_MACHINE\\System\\Microsoft\\Run",
                "HKEY_LOCAL_MACHINE\\System\\Vendor\\Run",
                "HKEY_LOCAL_MACHINE\\System\\Control\\Run",
            ],
        )

        # Test with multiple find specifications.
        find_specs = [
            registry_searcher.FindSpec(key_path_glob="HKEY_LOCAL_MACHINE\\Software\\*"),
            registry_searcher.FindSpec(
                key_path="HKEY_LOCAL_MACHINE\\Classes\\Vendor\\Run"
            ),
            registry_searcher.FindSpec(
                key_path_glob="HKEY_LOCAL_MACHINE\\*\\*\\Version"
            ),
        ]
        key_paths = list(searcher._FindInKey(root_key, find_specs, 0))
        self.assertEqual(
            key_paths,
            [
                "HKEY_LOCAL_MACHINE\\Software\\Microsoft",
                "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Version",
                "HKEY_LOCAL_MACHINE\\Software\\Vendor",
                "HKEY_LOCAL_MACHINE\\Software\\Vendor\\Version",
                "HKEY_LOCAL_MACHINE\\Software\\Control",
                "HKEY_LOCAL_MACHINE\\Software\\Control\\Version",
                "HKEY_LOCAL_MACHINE\\System\\Microsoft\\Version",
                "HKEY_LOCAL_MACHINE\\System\\Vendor\\Version",
                "HKEY_LOCAL_MACHINE\\System\\Control\\Version",
                "HKEY_LOCAL_MACHINE\\Classes\\Microsoft\\Version",
                "HKEY_LOCAL_MACHINE\\Classes\\Vendor\\Run",
                "HKEY_LOCAL_MACHINE\\Classes\\Vendor\\Version",
                "HKEY_LOCAL_MACHINE\\Classes\\Control\\Version",
            ],
        )

        # Test with a hierarchy deeper than the Python recursion limit.
        find_specs = [registry_searcher.FindSpec()]

        parent_key = deep_key = fake.FakeWinRegistryKey("")
        for index in range(1500):
            sub_key = fake.FakeWinRegistryKey(f"K{index:d}")
            parent_key.AddSubkey(sub_key.name, sub_key)
            parent_key = sub_key

        key_paths = list(searcher._FindInKey(deep_key, find_specs, 0))
        self.assertEqual(len(key_paths), 1501)

        # Test with a hierarchy where the deepest key is a leaf key at the maximum
        # recursion depth.
        parent_key = deep_key = fake.FakeWinRegistryKey("")
        for index in range(interface.WinRegistryKey.MAXIMUM_RECURSION_DEPTH):
            sub_key = fake.FakeWinRegistryKey(f"K{index:d}")
            parent_key.AddSubkey(sub_key.name, sub_key)
            parent_key = sub_key

        key_paths = list(searcher._FindInKey(deep_key, find_specs, 0))
        self.assertEqual(
            len(key_paths), interface.WinRegistryKey.MAXIMUM_RECURSION_DEPTH + 1
        )

        # Test with a hierarchy that contains a cycle, which must fail instead of
        # running forever. Note that AddSubkey cannot be used to create the cycle
        # since it sets the key paths of the subkeys recursively.
        cycle_key = fake.FakeWinRegistryKey(
            "HKEY_LOCAL_MACHINE", relative_key_path="HKEY_LOCAL_MACHINE"
        )
        # pylint: disable=protected-access
        cycle_key._subkeys["HKEY_LOCAL_MACHINE"] = cycle_key
        cycle_key._subkeys_list.append(cycle_key)

        with self.assertRaises(RecursionError):
            for _ in searcher._FindInKey(cycle_key, find_specs, 0):
                pass

    def _BuildCountingRegistry(self):
        """Builds a Windows Registry with HKEY_LOCAL_MACHINE\\Software\\*."""
        root_key = _CountingWinRegistryKey("")
        hklm_key = _CountingWinRegistryKey("HKEY_LOCAL_MACHINE")
        root_key.AddSubkey("HKEY_LOCAL_MACHINE", hklm_key)
        software_key = _CountingWinRegistryKey("Software")
        hklm_key.AddSubkey("Software", software_key)
        for name in ("Alpha", "Beta", "Gamma"):
            software_key.AddSubkey(name, _CountingWinRegistryKey(name))
        # Same name as a key above, but a different parent.
        hklm_key.AddSubkey("Alpha", _CountingWinRegistryKey("Alpha"))
        return _TestWinRegistry(root_key)

    def testFindReadsPathOnlyForMatches(self):
        """Tests that Find only builds the key path of matching keys."""
        searcher = registry_searcher.WinRegistrySearcher(self._BuildCountingRegistry())

        _CountingWinRegistryKey.path_builds = 0
        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_LOCAL_MACHINE\\Software\\Alpha"
        )
        key_paths = list(searcher.Find(find_specs=[find_spec]))
        self.assertEqual(key_paths, ["HKEY_LOCAL_MACHINE\\Software\\Alpha"])
        self.assertEqual(_CountingWinRegistryKey.path_builds, 1)

        searcher = registry_searcher.WinRegistrySearcher(self._BuildCountingRegistry())

        _CountingWinRegistryKey.path_builds = 0
        find_spec = registry_searcher.FindSpec(
            key_path_glob="HKEY_LOCAL_MACHINE\\Software\\*"
        )
        key_paths = list(searcher.Find(find_specs=[find_spec]))
        self.assertEqual(len(key_paths), 3)
        self.assertEqual(_CountingWinRegistryKey.path_builds, 3)

        # Several find specifications matching the same key share one path.
        searcher = registry_searcher.WinRegistrySearcher(self._BuildCountingRegistry())
        _CountingWinRegistryKey.path_builds = 0
        find_specs = [
            registry_searcher.FindSpec(key_path="HKEY_LOCAL_MACHINE\\Alpha"),
            registry_searcher.FindSpec(key_path_glob="HKEY_LOCAL_MACHINE\\A*"),
        ]
        key_paths = list(searcher.Find(find_specs=find_specs))
        self.assertEqual(key_paths, ["HKEY_LOCAL_MACHINE\\Alpha"] * 2)
        self.assertEqual(_CountingWinRegistryKey.path_builds, 1)

    def testFindWithNonMatchingKeyPaths(self):
        """Tests Find with specifications that do not match."""
        searcher = registry_searcher.WinRegistrySearcher(self._BuildCountingRegistry())

        for find_spec in (
            registry_searcher.FindSpec(key_path="HKEY_LOCAL_MACHINE\\Alpha\\Bogus"),
            registry_searcher.FindSpec(key_path="HKEY_CURRENT_USER\\Alpha"),
            registry_searcher.FindSpec(key_path="HKEY_LOCAL_MACHINE\\Bogus\\Alpha"),
            registry_searcher.FindSpec(key_path="Software\\Alpha"),
        ):
            self.assertEqual(list(searcher.Find(find_specs=[find_spec])), [])

        find_spec = registry_searcher.FindSpec(
            key_path_regex=["HKEY_LOCAL_MACHINE", "Software", "(Alpha|Gamma)"]
        )
        self.assertEqual(
            list(searcher.Find(find_specs=[find_spec])),
            [
                "HKEY_LOCAL_MACHINE\\Software\\Alpha",
                "HKEY_LOCAL_MACHINE\\Software\\Gamma",
            ],
        )

    def testFindMatchesCompareKeyPath(self):
        """Tests Find results equal the full CompareKeyPath comparison."""
        searcher = registry_searcher.WinRegistrySearcher(self._BuildCountingRegistry())

        specs = [
            {"key_path": "HKEY_LOCAL_MACHINE\\Software\\beta"},
            {"key_path_glob": "HKEY_LOCAL_MACHINE\\*\\?lpha"},
            {"key_path_glob": "*\\Software"},
            {"key_path_regex": ["HKEY_LOCAL_MACHINE", ".*"]},
            {"key_path": ["HKEY_LOCAL_MACHINE", "Alpha"]},
        ]
        for spec in specs:
            expected = []
            stack = list(
                reversed(list(searcher._win_registry.GetRootKey().GetSubkeys()))
            )
            while stack:
                registry_key = stack.pop()
                reference_spec = registry_searcher.FindSpec(**spec)
                number_of_segments = len(registry_key.path.split("\\"))
                if (
                    number_of_segments == reference_spec._number_of_key_path_segments
                    and reference_spec.CompareKeyPath(registry_key)
                ):
                    expected.append(registry_key.path)
                stack.extend(reversed(list(registry_key.GetSubkeys())))

            find_spec = registry_searcher.FindSpec(**spec)
            self.assertEqual(
                sorted(searcher.Find(find_specs=[find_spec])), sorted(expected), spec
            )

    def testFindWithKeyNameContainingKeyPathSeparator(self):
        """Tests Find with a key name that contains a key path separator."""
        root_key = fake.FakeWinRegistryKey("")
        hklm_key = fake.FakeWinRegistryKey("HKEY_LOCAL_MACHINE")
        root_key.AddSubkey("HKEY_LOCAL_MACHINE", hklm_key)
        system_key = fake.FakeWinRegistryKey("System")
        hklm_key.AddSubkey("System", system_key)
        system_key.AddSubkey("B", fake.FakeWinRegistryKey("B"))
        registry_key = fake.FakeWinRegistryKey("A\\B")
        system_key.AddSubkey("A\\B", registry_key)
        registry_key.AddSubkey("C", fake.FakeWinRegistryKey("C"))

        self.assertEqual(registry_key.path, "HKEY_LOCAL_MACHINE\\System\\A\\B")

        searcher = registry_searcher.WinRegistrySearcher(_TestWinRegistry(root_key))

        find_spec = registry_searcher.FindSpec(key_path="HKEY_LOCAL_MACHINE\\System\\B")
        key_paths = list(searcher.Find(find_specs=[find_spec]))
        self.assertEqual(key_paths, ["HKEY_LOCAL_MACHINE\\System\\B"])

        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_LOCAL_MACHINE\\System\\B\\C"
        )
        key_paths = list(searcher.Find(find_specs=[find_spec]))
        self.assertEqual(key_paths, [])

        find_spec = registry_searcher.FindSpec(
            key_path_glob="HKEY_LOCAL_MACHINE\\System\\*"
        )
        key_paths = list(searcher.Find(find_specs=[find_spec]))
        self.assertEqual(key_paths, ["HKEY_LOCAL_MACHINE\\System\\B"])

    def testFindWithMappedRootKeyName(self):
        """Tests Find with mapped root keys that have an internal name."""
        win_registry = registry.WinRegistry()

        registry_file = fake.FakeWinRegistryFile(key_path_prefix="HKEY_CURRENT_USER")
        registry_file._root_key = fake.FakeWinRegistryKey(
            "S-1-5-21-0000000000-0000000000-0000000000-1000",
            key_path_prefix="HKEY_CURRENT_USER",
        )
        registry_file.AddKeyByPath("\\", fake.FakeWinRegistryKey("Software"))
        registry_file.AddKeyByPath("\\Software", fake.FakeWinRegistryKey("Microsoft"))
        win_registry.MapFile("HKEY_CURRENT_USER", registry_file)

        registry_file = fake.FakeWinRegistryFile(
            key_path_prefix="HKEY_LOCAL_MACHINE\\Software"
        )
        registry_file._root_key = fake.FakeWinRegistryKey(
            "CsiTool-CreateHive-{00000000-0000-0000-0000-000000000000}",
            key_path_prefix="HKEY_LOCAL_MACHINE\\Software",
        )
        registry_file.AddKeyByPath("\\", fake.FakeWinRegistryKey("Microsoft"))
        win_registry.MapFile("HKEY_LOCAL_MACHINE\\Software", registry_file)

        searcher = registry_searcher.WinRegistrySearcher(win_registry)

        for key_path in (
            "HKEY_CURRENT_USER",
            "HKEY_CURRENT_USER\\Software",
            "HKEY_CURRENT_USER\\Software\\Microsoft",
            "HKEY_LOCAL_MACHINE\\Software",
            "HKEY_LOCAL_MACHINE\\Software\\Microsoft",
        ):
            find_spec = registry_searcher.FindSpec(key_path=key_path)
            key_paths = list(searcher.Find(find_specs=[find_spec]))
            self.assertEqual(key_paths, [key_path])

    def testFindWithSoftwareAndNTUserFiles(self):
        """Tests the Find function with SOFTWARE and NTUSER.DAT files."""
        ntuser_test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(ntuser_test_path)

        software_test_path = self._GetTestFilePath(["SOFTWARE"])
        self._SkipIfPathNotExists(software_test_path)

        win_registry = registry.WinRegistry(
            registry_file_reader=test_registry.TestREGFWinRegistryFileReader()
        )
        win_registry.OpenAndMapFile(ntuser_test_path)
        win_registry.OpenAndMapFile(software_test_path)

        searcher = registry_searcher.WinRegistrySearcher(win_registry)

        for key_path in (
            "HKEY_CURRENT_USER\\Software",
            "HKEY_CURRENT_USER\\Software\\Microsoft",
            "HKEY_LOCAL_MACHINE\\Software",
            "HKEY_LOCAL_MACHINE\\Software\\Microsoft",
        ):
            find_spec = registry_searcher.FindSpec(key_path=key_path)
            key_paths = list(searcher.Find(find_specs=[find_spec]))
            self.assertEqual(key_paths, [key_path])

        find_spec = registry_searcher.FindSpec(
            key_path_glob="HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows*"
        )
        key_paths = list(searcher.Find(find_specs=[find_spec]))
        self.assertIn("HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows", key_paths)
        self.assertIn("HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows NT", key_paths)

    def testFind(self):
        """Tests the Find function."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        win_registry = registry.WinRegistry(
            registry_file_reader=test_registry.TestREGFWinRegistryFileReader()
        )
        win_registry.OpenAndMapFile(test_path)

        searcher = registry_searcher.WinRegistrySearcher(win_registry)

        # Test with key path.
        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_LOCAL_MACHINE\\System\\ControlSet001"
        )

        expected_key_paths = ["HKEY_LOCAL_MACHINE\\System\\ControlSet001"]
        key_paths = list(searcher.Find(find_specs=[find_spec]))
        self.assertEqual(key_paths, expected_key_paths)

        # Test with key path glob.
        find_spec = registry_searcher.FindSpec(
            key_path_glob="HKEY_LOCAL_MACHINE\\System\\ControlSet001\\*"
        )

        expected_key_paths = [
            "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Control",
            "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Enum",
            "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Hardware Profiles",
            "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Policies",
            "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Services",
        ]
        key_paths = list(searcher.Find(find_specs=[find_spec]))
        self.assertEqual(key_paths, expected_key_paths)

        # Test with key path regular expression (must not mutate caller's list).
        regex_segments = ["HKEY_LOCAL_MACHINE", "System", "ControlSet001", ".*"]
        find_spec = registry_searcher.FindSpec(key_path_regex=regex_segments)

        expected_key_paths = [
            "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Control",
            "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Enum",
            "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Hardware Profiles",
            "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Policies",
            "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Services",
        ]
        key_paths = list(searcher.Find(find_specs=[find_spec]))
        self.assertEqual(key_paths, expected_key_paths)
        self.assertEqual(
            regex_segments, ["HKEY_LOCAL_MACHINE", "System", "ControlSet001", ".*"]
        )

        # Empty/root key path must not yield all root keys.
        find_spec = registry_searcher.FindSpec(key_path="\\")
        self.assertEqual(list(searcher.Find(find_specs=[find_spec])), [])

        # Test with CurrentControlSet.
        find_spec = registry_searcher.FindSpec(
            key_path_glob="HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\*"
        )

        expected_key_paths = [
            "HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Control",
            "HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Enum",
            "HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Hardware Profiles",
            "HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Policies",
            "HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Services",
        ]
        key_paths = list(searcher.Find(find_specs=[find_spec]))
        self.assertEqual(key_paths, expected_key_paths)

        # Test with key path glob and value name.
        find_spec = registry_searcher.FindSpec(
            key_path_glob="HKEY_LOCAL_MACHINE\\System\\*", value_name="Current"
        )

        expected_key_paths = ["HKEY_LOCAL_MACHINE\\System\\Select"]
        key_paths = list(searcher.Find(find_specs=[find_spec]))
        self.assertEqual(key_paths, expected_key_paths)

        # Test with key path and non-existing value name.
        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_LOCAL_MACHINE\\System\\Select", value_name="Bogus"
        )

        key_paths = list(searcher.Find(find_specs=[find_spec]))
        self.assertEqual(key_paths, [])

        # Test with value name only.
        find_spec = registry_searcher.FindSpec(value_name="LastKnownGood")

        expected_key_paths = ["HKEY_LOCAL_MACHINE\\System\\Select"]
        key_paths = list(searcher.Find(find_specs=[find_spec]))
        self.assertEqual(key_paths, expected_key_paths)

        # Test with key path and value name glob.
        find_spec = registry_searcher.FindSpec(
            key_path_glob="HKEY_LOCAL_MACHINE\\System\\*", value_name_glob="Last*Good"
        )

        expected_key_paths = ["HKEY_LOCAL_MACHINE\\System\\Select"]
        key_paths = list(searcher.Find(find_specs=[find_spec]))
        self.assertEqual(key_paths, expected_key_paths)

        # Test with key path and value name regular expression.
        find_spec = registry_searcher.FindSpec(
            key_path_glob="HKEY_LOCAL_MACHINE\\System\\*",
            value_name_regex="LastKnown.*",
        )

        expected_key_paths = ["HKEY_LOCAL_MACHINE\\System\\Select"]
        key_paths = list(searcher.Find(find_specs=[find_spec]))
        self.assertEqual(key_paths, expected_key_paths)

        # Test without find specifications.
        win_registry = registry.WinRegistry(
            registry_file_reader=test_registry.TestREGFWinRegistryFileReader()
        )
        win_registry.OpenAndMapFile(test_path)

        searcher = registry_searcher.WinRegistrySearcher(win_registry)
        key_paths = list(searcher.Find())
        self.assertEqual(len(key_paths), 31353)

    def testFindValues(self):
        """Tests the FindValues function."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        win_registry = registry.WinRegistry(
            registry_file_reader=test_registry.TestREGFWinRegistryFileReader()
        )
        win_registry.OpenAndMapFile(test_path)

        searcher = registry_searcher.WinRegistrySearcher(win_registry)

        # Test with key path and exact value name (case-insensitive).
        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_LOCAL_MACHINE\\System\\Select", value_name="current"
        )
        self.assertEqual(
            list(searcher.FindValues(find_specs=[find_spec])),
            [("HKEY_LOCAL_MACHINE\\System\\Select", "Current")],
        )

        # Test with key path and value name glob.
        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_LOCAL_MACHINE\\System\\Select", value_name_glob="*e*"
        )
        self.assertEqual(
            sorted(searcher.FindValues(find_specs=[find_spec])),
            [
                ("HKEY_LOCAL_MACHINE\\System\\Select", "Current"),
                ("HKEY_LOCAL_MACHINE\\System\\Select", "Default"),
                ("HKEY_LOCAL_MACHINE\\System\\Select", "Failed"),
            ],
        )

        # Test with key path and value name regular expression.
        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_LOCAL_MACHINE\\System\\Select",
            value_name_regex="(Current|LastKnownGood)",
        )
        self.assertEqual(
            sorted(searcher.FindValues(find_specs=[find_spec])),
            [
                ("HKEY_LOCAL_MACHINE\\System\\Select", "Current"),
                ("HKEY_LOCAL_MACHINE\\System\\Select", "LastKnownGood"),
            ],
        )

        # Test with key path only (yields all values in the key).
        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_LOCAL_MACHINE\\System\\Select"
        )
        self.assertEqual(
            sorted(searcher.FindValues(find_specs=[find_spec])),
            [
                ("HKEY_LOCAL_MACHINE\\System\\Select", "Current"),
                ("HKEY_LOCAL_MACHINE\\System\\Select", "Default"),
                ("HKEY_LOCAL_MACHINE\\System\\Select", "Failed"),
                ("HKEY_LOCAL_MACHINE\\System\\Select", "LastKnownGood"),
            ],
        )

        # Test with value name glob only across the whole hive.
        find_spec = registry_searcher.FindSpec(value_name_glob="LastKnown*")
        self.assertEqual(
            list(searcher.FindValues(find_specs=[find_spec])),
            [("HKEY_LOCAL_MACHINE\\System\\Select", "LastKnownGood")],
        )

    def testFindValuesWithDefaultValue(self):
        """Tests the FindValues function with a default (nameless) value."""
        test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(test_path)

        win_registry = registry.WinRegistry(
            registry_file_reader=test_registry.TestREGFWinRegistryFileReader()
        )
        win_registry.OpenAndMapFile(test_path)

        searcher = registry_searcher.WinRegistrySearcher(win_registry)

        key_path = "HKEY_CURRENT_USER\\AppEvents\\EventLabels\\.Default"
        for find_spec in (
            registry_searcher.FindSpec(key_path=key_path, value_name=""),
            registry_searcher.FindSpec(key_path=key_path, value_name_regex=""),
        ):
            results = list(searcher.FindValues(find_specs=[find_spec]))
            self.assertEqual(results, [(key_path, "")])

            found_key_path, found_value_name = results[0]
            registry_key = searcher.GetKeyByPath(found_key_path)
            self.assertIsNotNone(registry_key.GetValueByName(found_value_name))

    def testFindValuesReadsPathOnlyForMatchesAndSupportsNoSpecs(self):
        """Tests FindValues builds paths lazily and supports find_specs=None."""
        root_key = _CountingWinRegistryKey("")
        hklm_key = _CountingWinRegistryKey("HKEY_LOCAL_MACHINE")
        root_key.AddSubkey("HKEY_LOCAL_MACHINE", hklm_key)

        key_with_values = _CountingWinRegistryKey(
            "WithValues",
            values=[
                fake.FakeWinRegistryValue("First"),
                fake.FakeWinRegistryValue("Second"),
            ],
        )
        hklm_key.AddSubkey("WithValues", key_with_values)

        empty_key = _CountingWinRegistryKey("Empty")
        hklm_key.AddSubkey("Empty", empty_key)

        searcher = registry_searcher.WinRegistrySearcher(_TestWinRegistry(root_key))

        # No find_specs yields all values and builds the key path only once.
        _CountingWinRegistryKey.path_builds = 0
        results = list(searcher.FindValues())
        self.assertEqual(
            results,
            [
                ("HKEY_LOCAL_MACHINE\\WithValues", "First"),
                ("HKEY_LOCAL_MACHINE\\WithValues", "Second"),
            ],
        )
        self.assertEqual(_CountingWinRegistryKey.path_builds, 1)

    def testGetKeyByPath(self):
        """Tests the GetKeyByPath function."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        win_registry = registry.WinRegistry(
            registry_file_reader=test_registry.TestREGFWinRegistryFileReader()
        )
        win_registry.OpenAndMapFile(test_path)

        searcher = registry_searcher.WinRegistrySearcher(win_registry)

        registry_key = searcher.GetKeyByPath(
            "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Control"
        )
        self.assertIsNotNone(registry_key)

        registry_key = searcher.GetKeyByPath(
            "HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Control"
        )
        self.assertIsNotNone(registry_key)

    def testGetKeyByPathOfFoundKey(self):
        """Tests the GetKeyByPath function on a key yielded by Find."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        win_registry = _CountingWinRegistry(
            registry_file_reader=test_registry.TestREGFWinRegistryFileReader()
        )
        win_registry.OpenAndMapFile(test_path)

        searcher = registry_searcher.WinRegistrySearcher(win_registry)
        find_spec = registry_searcher.FindSpec(
            key_path_glob="HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\*"
        )
        number_of_keys = 0
        for key_path in searcher.Find(find_specs=[find_spec]):
            # Test that the found key is not looked up again.
            win_registry.key_paths = []
            registry_key = searcher.GetKeyByPath(key_path)
            self.assertEqual(win_registry.key_paths, [])

            # Test that the found key is the same as the key that is looked up.
            expected_registry_key = win_registry.GetKeyByPath(key_path)
            self.assertEqual(registry_key.path, expected_registry_key.path)
            self.assertEqual(registry_key.offset, expected_registry_key.offset)
            number_of_keys += 1

            # Test that a different key path is looked up.
            win_registry.key_paths = []
            registry_key = searcher.GetKeyByPath("HKEY_LOCAL_MACHINE\\System")
            self.assertEqual(registry_key.path, "HKEY_LOCAL_MACHINE\\System")
            self.assertEqual(win_registry.key_paths, ["HKEY_LOCAL_MACHINE\\System"])

        self.assertGreater(number_of_keys, 0)

        # Test that no key is kept after the search has finished.
        self.assertIsNone(searcher._found_registry_key)

        # Test that no key is kept after the search has been stopped early.
        generator = searcher.Find(find_specs=[find_spec])
        for _ in generator:
            self.assertIsNotNone(searcher._found_registry_key)
            break

        generator.close()
        self.assertIsNone(searcher._found_registry_key)

        # Test that a virtual key is not kept.
        find_spec = registry_searcher.FindSpec(key_path="HKEY_USERS")
        for key_path in searcher.Find(find_specs=[find_spec]):
            self.assertEqual(key_path, "HKEY_USERS")
            self.assertIsNone(searcher._found_registry_key)
            self.assertIsNone(searcher.GetKeyByPath(key_path))

    def testGetKeyByPathOfFoundKeyWithChangedMappings(self):
        """Tests the GetKeyByPath function after the mappings have changed."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        win_registry = _CountingWinRegistry(
            registry_file_reader=test_registry.TestREGFWinRegistryFileReader()
        )
        win_registry.OpenAndMapFile(test_path)

        searcher = registry_searcher.WinRegistrySearcher(win_registry)
        find_spec = registry_searcher.FindSpec(
            key_path="HKEY_LOCAL_MACHINE\\System\\Select"
        )

        # Test mapping another file while the search is paused.
        generator = searcher.Find(find_specs=[find_spec])
        key_path = next(generator)
        found_registry_key = searcher.GetKeyByPath(key_path)
        self.assertIsNotNone(found_registry_key)

        win_registry.OpenAndMapFile(test_path)

        win_registry.key_paths = []
        registry_key = searcher.GetKeyByPath(key_path)
        self.assertEqual(win_registry.key_paths, [key_path])
        self.assertIsNot(registry_key, found_registry_key)
        self.assertEqual(registry_key.number_of_values, 4)

        generator.close()

        # Test closing the Windows Registry while the search is paused.
        generator = searcher.Find(find_specs=[find_spec])
        key_path = next(generator)
        self.assertIsNotNone(searcher.GetKeyByPath(key_path))

        win_registry.Close()

        self.assertIsNone(searcher.GetKeyByPath(key_path))

        generator.close()

    def testGetKeyByPathOfFoundKeyWithContinuedSearch(self):
        """Tests the GetKeyByPath function on a search continued with new mappings."""
        registry_files = []
        for _ in range(2):
            registry_file = fake.FakeWinRegistryFile()
            for name in ("Key1", "Key2", "Key3", "Key4"):
                registry_file.AddKeyByPath("\\", fake.FakeWinRegistryKey(name))
            registry_files.append(registry_file)

        win_registry = _CountingWinRegistry()
        win_registry.MapFile("HKEY_LOCAL_MACHINE\\System", registry_files[0])

        searcher = registry_searcher.WinRegistrySearcher(win_registry)
        find_spec = registry_searcher.FindSpec(
            key_path_glob="HKEY_LOCAL_MACHINE\\System\\*"
        )
        generator = searcher.Find(find_specs=[find_spec])
        key_path = next(generator)

        win_registry.key_paths = []
        old_registry_key = searcher.GetKeyByPath(key_path)
        self.assertEqual(win_registry.key_paths, [])

        # Test continuing the search after another file was mapped.
        win_registry.MapFile("HKEY_LOCAL_MACHINE\\System", registry_files[1])

        key_path = next(generator)

        win_registry.key_paths = []
        registry_key = searcher.GetKeyByPath(key_path)
        self.assertEqual(win_registry.key_paths, [key_path])
        self.assertIs(registry_key, registry_files[1].GetKeyByPath("\\Key2"))

        # Test that a new search uses the file that is mapped.
        new_generator = searcher.Find(find_specs=[find_spec])
        key_path = next(new_generator)

        win_registry.key_paths = []
        registry_key = searcher.GetKeyByPath(key_path)
        self.assertEqual(win_registry.key_paths, [])
        self.assertIsNot(registry_key, old_registry_key)
        self.assertIs(registry_key, registry_files[1].GetKeyByPath("\\Key1"))

        # Test continuing the search after the Windows Registry was closed.
        win_registry.Close()

        for paused_generator in (generator, new_generator):
            key_path = next(paused_generator)
            self.assertIsNone(searcher.GetKeyByPath(key_path))
            paused_generator.close()

    def testSplitKeyPath(self):
        """Tests the SplitKeyPath function."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        win_registry = registry.WinRegistry(
            registry_file_reader=test_registry.TestREGFWinRegistryFileReader()
        )
        win_registry.OpenAndMapFile(test_path)

        searcher = registry_searcher.WinRegistrySearcher(win_registry)

        path_segments = searcher.SplitKeyPath(
            "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Control"
        )
        self.assertEqual(len(path_segments), 4)


if __name__ == "__main__":
    unittest.main()
