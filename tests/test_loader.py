import os
import tempfile
import textwrap
import unittest

from actions_audit import loader
from actions_audit.loader import Map, Scalar, WorkflowError, expression_line, load_yaml


class LoaderTests(unittest.TestCase):
    def test_on_key_stays_a_string(self):
        # per PyYAML "on" da solo e' il booleano True: qui deve restare la chiave "on"
        data = load_yaml("on: push\njobs: {}\n")
        self.assertIn("on", data)
        self.assertNotIn(True, data)
        self.assertEqual(data["on"], "push")

    def test_lines_are_kept(self):
        data = load_yaml(textwrap.dedent("""\
            name: x
            jobs:
              build:
                runs-on: ubuntu-latest
            """))
        self.assertIsInstance(data, Map)
        self.assertEqual(data.key_lines["jobs"], 2)
        self.assertEqual(data["jobs"]["build"].line, 4)
        self.assertIsInstance(data["jobs"]["build"]["runs-on"], Scalar)
        self.assertEqual(data["jobs"]["build"]["runs-on"].line, 4)

    def test_types_are_kept_for_values(self):
        data = load_yaml("a: false\nb: 3\nc: 'false'\n")
        self.assertIs(data["a"], False)
        self.assertEqual(data["b"], 3)
        self.assertEqual(data["c"], "false")

    def test_expression_line_in_block(self):
        data = load_yaml(textwrap.dedent("""\
            run: |
              echo one
              echo ${{ x }}
            """))
        script = data["run"]
        self.assertEqual(expression_line(script, script.index("${{")), 3)

    def test_expression_line_in_plain_scalar(self):
        data = load_yaml("a: 1\nrun: echo ${{ x }}\n")
        self.assertEqual(expression_line(data["run"], data["run"].index("${{")), 2)

    def test_invalid_yaml_gives_line(self):
        with self.assertRaises(WorkflowError) as ctx:
            load_yaml("jobs:\n  a: [1, 2\n")
        self.assertIn("invalid YAML", str(ctx.exception))
        self.assertIn("line", str(ctx.exception))

    def test_alias_bomb_is_stopped(self):
        lines = ['a: &a ["x","x","x","x","x","x","x","x","x","x"]']
        for i in range(1, 9):
            prev = chr(ord("a") + i - 1)
            cur = chr(ord("a") + i)
            lines.append(f"{cur}: &{cur} [" + ",".join([f"*{prev}"] * 10) + "]")
        with self.assertRaises(WorkflowError) as ctx:
            load_yaml("\n".join(lines) + "\n")
        self.assertIn("too many", str(ctx.exception))

    def test_deep_nesting_is_stopped(self):
        text = "a: " + "[" * 100 + "]" * 100 + "\n"
        with self.assertRaises(WorkflowError):
            load_yaml(text)

    def test_size_limit(self):
        old = loader.MAX_BYTES
        loader.MAX_BYTES = 100
        try:
            with self.assertRaises(WorkflowError):
                load_yaml("a: " + "x" * 200 + "\n")
        finally:
            loader.MAX_BYTES = old

    def test_merge_keys(self):
        data = load_yaml(textwrap.dedent("""\
            base: &base
              runs-on: ubuntu-latest
              timeout-minutes: 5
            job:
              <<: *base
              timeout-minutes: 10
            """))
        self.assertEqual(data["job"]["runs-on"], "ubuntu-latest")
        self.assertEqual(data["job"]["timeout-minutes"], 10)
        self.assertNotIn("<<", data["job"])

    def test_complex_key_is_rejected(self):
        with self.assertRaises(WorkflowError):
            load_yaml("? [a, b]\n: c\n")

    def test_empty_document(self):
        self.assertIsNone(load_yaml(""))

    def test_multiple_documents_are_rejected(self):
        with self.assertRaises(WorkflowError):
            load_yaml("a: 1\n---\nb: 2\n")

    def test_python_tags_are_rejected_and_never_run(self):
        with tempfile.TemporaryDirectory() as folder:
            marker = os.path.join(folder, "hacked")
            for text in [f"a: !!python/object/apply:os.system ['touch {marker}']\n",
                         f"a: !!python/object/apply:os.system\n  args: ['touch {marker}']\n",
                         "a: !!python/name:os.system ''\n"]:
                with self.subTest(text=text):
                    with self.assertRaises(WorkflowError):
                        load_yaml(text)
            self.assertFalse(os.path.exists(marker))


if __name__ == "__main__":
    unittest.main()
