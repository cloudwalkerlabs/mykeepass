"""Negative tests for the generated-code and licensing trust boundary."""
import pathlib
import shutil
import tempfile
import unittest

from check_slint_policy import ROOT, check


class SlintPolicyTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = pathlib.Path(self.directory.name)
        for name in ["Cargo.toml", "about.toml", "about.hbs"]:
            shutil.copyfile(ROOT / name, self.root / name)
        for name in ["crates/mykeepass-slint-view", "docs/licenses"]:
            shutil.copytree(ROOT / name, self.root / name)
        # Another workspace member ensures the forbid inheritance is checked.
        other = self.root / "crates/controller"
        other.mkdir()
        (other / "Cargo.toml").write_text('[lints]\nworkspace = true\n')

    def test_accepts_reviewed_boundary(self):
        check(self.root)

    def reject_change(self, name, transform):
        path = self.root / name
        path.write_text(transform(path.read_text()))
        with self.assertRaises(AssertionError):
            check(self.root)

    def test_rejects_handwritten_code_in_view(self):
        self.reject_change("crates/mykeepass-slint-view/src/lib.rs", lambda s: s + "pub fn bypass() {}\n")

    def test_rejects_extra_module(self):
        (self.root / "crates/mykeepass-slint-view/src/extra.rs").write_text("// unexpected module\n")
        with self.assertRaises(AssertionError):
            check(self.root)

    def test_rejects_build_script_lint_bypass(self):
        self.reject_change("crates/mykeepass-slint-view/build.rs", lambda s: s.replace("forbid", "allow"))

    def test_rejects_controller_lint_exception(self):
        self.reject_change("crates/controller/Cargo.toml", lambda _: '[lints.rust]\nunsafe_code = "deny"\n')

    def test_rejects_additional_backend_feature(self):
        self.reject_change("Cargo.toml", lambda s: s.replace('"backend-winit",', '"backend-winit", "renderer-femtovg",'))

    def test_rejects_missing_bundled_notice(self):
        self.reject_change("about.hbs", lambda _: "notice omitted")

    def test_rejects_global_license_acceptance(self):
        self.reject_change("about.toml", lambda s: s.replace('accepted = [', 'accepted = ["LicenseRef-Slint-Royalty-free-2.0",', 1))

    def test_rejects_other_package_custom_license(self):
        self.reject_change("about.toml", lambda s: s + '\n[unreviewed]\naccepted = ["LicenseRef-Slint-Royalty-free-2.0"]\n')


if __name__ == "__main__":
    unittest.main()
