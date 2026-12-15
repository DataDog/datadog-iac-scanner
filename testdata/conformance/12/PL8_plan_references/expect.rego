# A plan reference whose value the plan knows is a candidate only of the
# instances whose identity has it: the known choice names role a alone, which
# it is certain to, and the template names none. A reference whose value is
# unknown is a candidate of what it references.
package conformance

import data.datadog.scoped

att := input.resources.aws_iam_role_policy_attachment

links(name) := scoped.links(att[sprintf("aws_iam_role_policy_attachment.%s", [name])], "out", "aws_iam_role", ["role"])

a := {"aws_iam_role.r[\"a\"]"}

pass if {
	every name in ["direct", "chosen"] {
		links(name) == {"linked": a, "candidates": a}
	}
	links("template") == {"linked": set(), "candidates": set()}
	links("unknown") == {"linked": set(), "candidates": {"aws_iam_role.r[\"b\"]"}}
}
