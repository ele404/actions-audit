import unittest

from actions_audit.expressions import (
    env_names,
    expressions,
    input_fields,
    normalize,
    untrusted_fields,
)


class ExpressionTests(unittest.TestCase):
    def test_finds_expressions(self):
        found = expressions("echo ${{ a }} and ${{b}}")
        self.assertEqual([e for _, e in found], ["${{ a }}", "${{b}}"])

    def test_untrusted_fields(self):
        for expr in ["${{ github.event.issue.title }}",
                     "${{ github.event.pull_request.body }}",
                     "${{ github.event.comment.body }}",
                     "${{ github.event.review.body }}",
                     "${{ github.event.head_commit.message }}",
                     "${{ github.event.commits[0].author.email }}",
                     "${{ github.event.pull_request.head.ref }}",
                     "${{ github.head_ref }}",
                     "${{ github.event.workflow_run.head_branch }}",
                     "${{ github.event.discussion.title }}",
                     "${{ github.event.pages[0].page_name }}",
                     "${{ toJSON(github.event) }}",
                     "${{ toJson(github.event.issue) }}"]:
            with self.subTest(expr=expr):
                self.assertTrue(untrusted_fields(expr), expr)

    def test_safe_fields(self):
        for expr in ["${{ github.event.issue.number }}",
                     "${{ github.event.pull_request.head.sha }}",
                     "${{ github.sha }}",
                     "${{ github.event.pull_request.base.ref }}",
                     "${{ secrets.TOKEN }}",
                     "${{ github.event.issue.title_length }}",
                     "${{ steps.meta.outputs.github.event.issue.title }}",
                     "${{ toJSON(github.event.repository) }}"]:
            with self.subTest(expr=expr):
                self.assertFalse(untrusted_fields(expr), expr)

    def test_bracket_syntax_and_case(self):
        self.assertTrue(untrusted_fields("${{ github.event['issue']['title'] }}"))
        self.assertTrue(untrusted_fields('${{ github.event["pull_request"].body }}'))
        self.assertTrue(untrusted_fields("${{ GITHUB.EVENT.ISSUE.TITLE }}"))

    def test_inside_functions(self):
        self.assertTrue(untrusted_fields("${{ format('x {0}', github.event.issue.body) }}"))

    def test_inputs(self):
        self.assertEqual(input_fields("${{ inputs.version }}"), ["inputs.version"])
        self.assertEqual(input_fields("${{ github.event.inputs.tag }}"), ["github.event.inputs.tag"])
        self.assertEqual(input_fields("${{ steps.inputs.outputs.x }}"), [])

    def test_env_names(self):
        self.assertEqual(env_names("${{ env.TITLE }}"), ["title"])
        self.assertEqual(env_names("${{ github.env.X }}"), [])

    def test_normalize(self):
        self.assertEqual(normalize("github.event['a'][0].B"), "github.event.a.*.b")


if __name__ == "__main__":
    unittest.main()
