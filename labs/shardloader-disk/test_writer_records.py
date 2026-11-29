"""Offline regression checks for the join between a file event and a writer."""
from contextlib import redirect_stdout
from io import StringIO
import unittest

from verify_writer_records import HERE, read, verify


class WriterRecordsTest(unittest.TestCase):
    def setUp(self):
        self.rows = read(HERE / "vt-writer-records.json")["reports"]

    def row(self, kind, vendor):
        return next(r for r in self.rows if (r["input"], r["sandbox_name"]) == (kind, vendor))

    def check(self):
        with redirect_stdout(StringIO()):
            verify(self.rows)

    def test_published_rows(self):
        self.check()

    def test_windows_case_slashes_and_quoted_arguments(self):
        self.row("dll", "Zenbox")["process_tree_writer"]["name"] = (
            '"c:/WINDOWS/SysWOW64/RUNDLL32.EXE" some arguments')
        self.check()

    def test_conflicting_process_images(self):
        actor = self.row("archive", "Zenbox")["process_tree_writer"]
        original = actor["name"]
        for command in (
            r'"C:\Elsewhere\Project Proposal.exe"',  # Same basename in another directory.
            r'Project Proposal.exe',                 # Basename alone.
            r'C:\Other.exe ' + original,             # Correct path only in the arguments.
            original[:-1],                           # Unterminated quoted image.
            original + ".backup",                    # Trailing text attached to quoted image.
            original.strip('"') + " arg",            # Unquoted path boundary is ambiguous.
        ):
            with self.subTest(command=command):
                actor["name"] = command
                with self.assertRaisesRegex(ValueError, "Process-tree image differs"):
                    self.check()

    def test_process_node_needs_a_dropped_file_pid(self):
        self.row("dll", "C2AE")["process_tree_writer"] = self.row("dll", "Zenbox")["process_tree_writer"]
        with self.assertRaisesRegex(ValueError, "without a dropped-file PID"):
            self.check()

    def test_process_node_needs_a_dropped_file(self):
        next(r for r in self.rows if r["drop"] is None)["process_tree_writer"] = (
            self.row("archive", "Zenbox")["process_tree_writer"])
        with self.assertRaisesRegex(ValueError, "without a destination row"):
            self.check()

    def test_missing_process_node(self):
        self.row("archive", "Zenbox")["process_tree_writer"] = None
        with self.assertRaisesRegex(ValueError, "matching PID or full destination"):
            self.check()


if __name__ == "__main__":
    unittest.main()
