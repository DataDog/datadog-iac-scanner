# package-name and policy-rule are checks of a rule module, so a library
# linted as one gets them as well.
package datadog.policy # want: invalid_package missing_rule

import data.datadog.scoped as dd

public(r) if dd.value(r, "attrs", ["acl"]) == "public-read"
