# Created and owned by Shoukhin.
import io
import stat
import unittest
import warnings
import zipfile
from tool import audit
def run(entries,**limits):
    buf=io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore",UserWarning)
        with zipfile.ZipFile(buf,"w",compression=zipfile.ZIP_DEFLATED) as z:
            for name,data in entries:
                if isinstance(name,str):
                    # Preserve the raw test name even on Windows, where the
                    # ZipInfo constructor otherwise normalizes backslashes.
                    entry=zipfile.ZipInfo(name)
                    entry.filename=name
                    entry.compress_type=zipfile.ZIP_DEFLATED
                    if name.endswith("/"):
                        entry.external_attr=(stat.S_IFDIR|0o755)<<16
                    z.writestr(entry,data)
                else:
                    z.writestr(name,data)
    with zipfile.ZipFile(buf) as z: return audit(z,**limits)
class Tests(unittest.TestCase):
    def test_clean(self):
        self.assertTrue(run([("docs/",""),("docs/readme.txt","hello")])["clean"])
    def test_paths(self):
        r=run([("../escape","x"),("/root","x"),("C:/path","x"),("a\\b","x"),("a//b","x")])
        self.assertEqual(r["finding_counts"]["absolute_path"],2)
        self.assertEqual(r["finding_counts"]["backslash"],1)
        self.assertGreaterEqual(r["finding_counts"]["unsafe_component"],2)
    def test_windows(self):
        r=run([("NUL.txt","x"),("a./file","x"),("folder/a:b","x")])
        self.assertEqual(r["finding_counts"]["windows_path_hazard"],3)
    def test_collision(self):
        r=run([("A.txt","x"),("a.TXT","y"),("a.TXT","z")])
        self.assertEqual(r["finding_counts"]["path_collision"],2)
    def test_unicode_collision(self):
        self.assertEqual(run([("caf\u00e9.txt","x"),("cafe\u0301.txt","y")])["finding_counts"]["path_collision"],1)
    def test_ancestor_conflicts(self):
        for entries in ([("a","x"),("a/b","y")],[("a/b","x"),("a","y")]):
            self.assertIn("file_directory_conflict",run(entries)["finding_counts"])
    def test_symlink(self):
        z=zipfile.ZipInfo("link");z.create_system=3;z.external_attr=(stat.S_IFLNK|0o777)<<16
        self.assertIn("special_file",run([(z,"target")])["finding_counts"])
    def test_limits(self):
        r=run([("a","x"*5000)],max_ratio=2,max_member_bytes=10,max_total_bytes=100)
        self.assertEqual(set(r["finding_counts"]),{"member_size_limit","compression_ratio_limit","total_size_limit"})
        self.assertEqual(run([("a","x"),("b","y")],max_members=1)["scanned"],0)
    def test_redacted_diagnostics(self):
        r=run([("../sensitive-example","x")])
        self.assertNotIn("sensitive-example",str(r))
    def test_invalid_limits(self):
        with self.assertRaises(ValueError): run([],max_members=0)
