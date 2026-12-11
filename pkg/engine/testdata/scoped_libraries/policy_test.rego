package datadog.policy_test

import data.datadog.policy as dd_policy

test_wildcard_principal_variants if {
	dd_policy.has_wildcard_principal({"Effect": "Allow", "Principal": "*"})
	dd_policy.has_wildcard_principal({"Effect": "Allow", "Principal": ["*"]})
	dd_policy.has_wildcard_principal({"Effect": "Allow", "Principal": {"AWS": ["*"]}})
	dd_policy.has_wildcard_principal({"Effect": "Allow", "Principal": {"AWS": ["arn:aws:iam::*:root"]}})
	not dd_policy.has_wildcard_principal({"Effect": "Allow", "Principal": {"AWS": ["arn:aws:iam::123456789012:root"]}})
	not dd_policy.has_wildcard_principal({"Effect": "Allow", "Principal": {"Service": ["s3.amazonaws.com"]}})
}

test_kms_alias_boundary if {
	dd_policy.is_managed_kms_alias("alias/aws/s3", "alias/aws/s3")
	dd_policy.is_managed_kms_alias("arn:aws:kms:us-east-1:123456789012:alias/aws/s3", "alias/aws/s3")
	not dd_policy.is_managed_kms_alias("alias/customer-alias/aws/s3", "alias/aws/s3")
	not dd_policy.is_managed_kms_alias("arn:aws:kms:us-east-1:123456789012:alias/customer-alias/aws/s3", "alias/aws/s3")
}

# The scanner links an alarm to the log metric filters whose metric it may
# watch under "metric" (confirmed or possible); cloudwatch_metric_monitored
# reads those links, then checks the alarm against the filter's metric.
# filter and alarm replace the parts of the default filter and alarm they set:
# a filter publishing the metric Changes in the namespace CIS, and an alarm on
# that metric.
_cw_input(filter, alarm, link) := {"resources": {
	"aws_cloudwatch_log_metric_filter": {"aws_cloudwatch_log_metric_filter.f": object.union(
		_cw_replace(
			{
				"id": "aws_cloudwatch_log_metric_filter.f",
				"type": "aws_cloudwatch_log_metric_filter",
				"attrs": {"metric_transformation": [{"name": "Changes", "namespace": "CIS", "value": "1"}]},
			},
			filter,
		),
		_cw_filter_link(link),
	)},
	"aws_cloudwatch_metric_alarm": {"aws_cloudwatch_metric_alarm.a": _cw_replace(
		{
			"id": "aws_cloudwatch_metric_alarm.a",
			"type": "aws_cloudwatch_metric_alarm",
			"attrs": {"metric_name": "Changes", "namespace": "CIS"},
		},
		alarm,
	)},
}}

_cw_replace(defaults, res) := object.union(object.remove(defaults, object.keys(res)), res)

_cw_filter_link("confirmed") := {"referenced_by": {"aws_cloudwatch_metric_alarm": {"metric": ["aws_cloudwatch_metric_alarm.a"]}}}

_cw_filter_link("possible") := {"inferred_referenced_by": {"aws_cloudwatch_metric_alarm": {"metric": ["aws_cloudwatch_metric_alarm.a"]}}}

_cw_filter_link("none") := {}

_cw_monitored(filter, alarm) if {
	inp := _cw_input(filter, alarm, "confirmed")
	dd_policy.cloudwatch_metric_monitored(inp.resources.aws_cloudwatch_log_metric_filter["aws_cloudwatch_log_metric_filter.f"]) with input as inp
}

_cw_alarm(attrs) := {"attrs": object.union({"metric_name": "Changes", "namespace": "CIS"}, attrs)}

test_cloudwatch_metric_monitored_by_a_linked_alarm if {
	some link in ["confirmed", "possible"]
	inp := _cw_input({}, {}, link)
	dd_policy.cloudwatch_metric_monitored(inp.resources.aws_cloudwatch_log_metric_filter["aws_cloudwatch_log_metric_filter.f"]) with input as inp
}

test_cloudwatch_metric_not_monitored_without_a_link if {
	inp := _cw_input({}, {}, "none")
	not dd_policy.cloudwatch_metric_monitored(inp.resources.aws_cloudwatch_log_metric_filter["aws_cloudwatch_log_metric_filter.f"]) with input as inp
}

test_cloudwatch_metric_monitored_in_the_same_region if {
	# computed.region is where the scanner says a resource is created.
	in_region := {"computed": {"region": "us-east-1"}}
	_cw_monitored(in_region, {"attrs": {"metric_name": "Changes", "namespace": "CIS"}, "computed": {"region": "us-east-1"}})
	not _cw_monitored(in_region, {"attrs": {"metric_name": "Changes", "namespace": "CIS"}, "computed": {"region": "eu-west-1"}})

	# An unknown region, or none recorded, may be the same.
	_cw_monitored(in_region, {"attrs": {"metric_name": "Changes", "namespace": "CIS"}, "computed_unknowns": {"region": true}})
	_cw_monitored(in_region, _cw_alarm({}))
	_cw_monitored({}, {"attrs": {"metric_name": "Changes", "namespace": "CIS"}, "computed": {"region": "eu-west-1"}})
}

_cw_query_metric := {"metric_name": "Changes", "namespace": "CIS"}

_cw_query(q) := {"attrs": {"metric_query": [q]}}

# A query m1 with the metric, whose result is not returned, and a query e1
# whose result is.
_cw_two_queries(e1) := {"attrs": {"metric_query": [
	{"id": "m1", "return_data": false, "metric": [_cw_query_metric]},
	object.union({"id": "e1", "return_data": true}, e1),
]}}

test_cloudwatch_metric_monitored_through_the_metrics_the_alarm_evaluates if {
	metric := _cw_query_metric
	_cw_monitored({}, _cw_query({"id": "m1", "metric": [metric]}))
	_cw_monitored({}, _cw_query({"id": "m1", "return_data": true, "metric": [metric]}))

	# A query whose result the alarm does not use, or of another account.
	not _cw_monitored({}, _cw_query({"id": "m1", "return_data": false, "metric": [metric]}))
	not _cw_monitored({}, _cw_query({"id": "m1", "account_id": "123456789012", "metric": [metric]}))

	# A query read by the expression of a used query is used.
	_cw_monitored({}, _cw_two_queries({"expression": "m1 * 2"}))
	not _cw_monitored({}, _cw_two_queries({"expression": "m10 * 2"}))

	# An unknown expression may read any query; an unknown account may be this one.
	_cw_monitored({}, object.union(_cw_two_queries({}), {"unknowns": {"metric_query": [null, {"expression": true}]}}))
	_cw_monitored({}, object.union(_cw_query({"id": "m1", "metric": [metric]}), {"unknowns": {"metric_query": [{"account_id": true}]}}))

	# An alarm with neither its own metric nor a metric query evaluates no metric.
	not _cw_monitored({}, {"attrs": {"namespace": "CIS"}})
	unknown_name := {"attrs": {"metric_transformation": [{"namespace": "CIS"}]}, "unknowns": {"metric_transformation": [{"name": true}]}}
	not _cw_monitored(unknown_name, {"attrs": {"namespace": "CIS"}})
}

test_cloudwatch_metric_monitored_through_a_query_whose_id_is_unknown if {
	# The expression of e1 may read m1, whose id is unknown, so m1's metric is
	# evaluated and monitored.
	inp := {
		"attrs": {"metric_query": [
			{"return_data": false, "metric": [_cw_query_metric]},
			{"id": "e1", "return_data": true, "expression": "m1 * 2"},
		]},
		"unknowns": {"metric_query": [{"id": true}]},
	}
	_cw_monitored({}, inp)
}

test_cloudwatch_unrelated_metric_query_fields_do_not_monitor if {
	# An unknown period does not change the metric a query reads, which is
	# another metric, so the filter is not monitored.
	alarm := {
		"attrs": {"metric_query": [{"id": "m1", "return_data": true, "metric": [{"metric_name": "Other", "namespace": "CIS"}]}]},
		"unknowns": {"metric_query": [{"metric": [{"period": true}]}]},
	}
	not _cw_monitored({}, alarm)
}

test_cloudwatch_metric_monitored_through_metric_queries_not_known if {
	# Metric queries from an unknown value, or a dynamic block, may evaluate
	# the filter's metric.
	unknown := {"attrs": {}, "unknowns": {"metric_query": true}}
	_cw_monitored({}, unknown)

	# A dynamic block generates a metric query with an unknown part.
	_cw_monitored({}, {"attrs": {"metric_query": [{"id": "q1"}]}, "unknowns": {"metric_query": [{"metric": true}]}})

	# Still only through a linked alarm in the same region.
	inp := _cw_input({}, unknown, "none")
	not dd_policy.cloudwatch_metric_monitored(inp.resources.aws_cloudwatch_log_metric_filter["aws_cloudwatch_log_metric_filter.f"]) with input as inp
	not _cw_monitored({"computed": {"region": "us-east-1"}}, object.union(unknown, {"computed": {"region": "eu-west-1"}}))
}

test_cloudwatch_metric_monitored_on_the_metric_name_and_namespace if {
	not _cw_monitored({}, _cw_alarm({"metric_name": "Other"}))
	not _cw_monitored({}, _cw_alarm({"namespace": "Other"}))
	_cw_monitored({}, {"attrs": {"namespace": "CIS"}, "unknowns": {"metric_name": true}})

	# An empty name or namespace names no metric.
	not _cw_monitored({"attrs": {"metric_transformation": [{"name": "Changes", "namespace": ""}]}}, _cw_alarm({"namespace": ""}))
	not _cw_monitored({"attrs": {"metric_transformation": [{"name": "Changes", "namespace": ""}]}}, {"attrs": {"metric_name": "Changes"}, "unknowns": {"namespace": true}})
	not _cw_monitored({"attrs": {"metric_transformation": [{"name": "Changes"}]}, "unknowns": {"metric_transformation": [{"namespace": true}]}}, _cw_alarm({"namespace": ""}))

	# A transformation that is unknown, or generated by a dynamic block, may be any metric.
	_cw_monitored({"attrs": {}, "unknowns": {"metric_transformation": true}}, _cw_alarm({"metric_name": "Other"}))
	_cw_monitored({"attrs": {"metric_transformation": [{"namespace": "CIS"}]}, "unknowns": {"metric_transformation": [{"name": true}]}}, _cw_alarm({"metric_name": "Other"}))
}

test_cloudwatch_metric_monitored_with_the_same_dimensions if {
	with_dims := {"attrs": {"metric_transformation": [{"name": "Changes", "namespace": "CIS", "dimensions": {"Bucket": "$.bucket"}}]}}
	_cw_monitored(with_dims, _cw_alarm({"dimensions": {"Bucket": "$.bucket"}}))
	not _cw_monitored(with_dims, _cw_alarm({}))
	not _cw_monitored(with_dims, _cw_alarm({"dimensions": {"Bucket": "other"}}))
	not _cw_monitored({}, _cw_alarm({"dimensions": {"Bucket": "b"}}))

	# Unknown dimensions, or an unknown value of a known key, may be the same.
	_cw_monitored({}, {"attrs": {"metric_name": "Changes", "namespace": "CIS"}, "unknowns": {"dimensions": true}})
	_cw_monitored(with_dims, {"attrs": {"metric_name": "Changes", "namespace": "CIS", "dimensions": {"Bucket": null}}, "unknowns": {"dimensions": {"Bucket": true}}})
	not _cw_monitored({}, {"attrs": {"metric_name": "Changes", "namespace": "CIS", "dimensions": {"Bucket": null}}, "unknowns": {"dimensions": {"Bucket": true}}})
	_cw_monitored({"attrs": {"metric_transformation": [{"name": "Changes", "namespace": "CIS"}]}, "unknowns": {"metric_transformation": [{"dimensions": true}]}}, _cw_alarm({"dimensions": {"Bucket": "b"}}))

	# The dimensions of a query metric are compared the same way.
	not _cw_monitored({}, {"attrs": {"metric_query": [{"id": "m1", "metric": [{"metric_name": "Changes", "namespace": "CIS", "dimensions": {"Bucket": "b"}}]}]}})
}

test_cloudwatch_metric_monitored_with_a_published_unit if {
	_cw_monitored({}, _cw_alarm({"unit": "None"}))
	_cw_monitored({}, _cw_alarm({"unit": ""}))
	not _cw_monitored({}, _cw_alarm({"unit": "Bytes"}))
	bytes := {"attrs": {"metric_transformation": [{"name": "Changes", "namespace": "CIS", "unit": "Bytes"}]}}
	_cw_monitored(bytes, _cw_alarm({"unit": "Bytes"}))
	not _cw_monitored(bytes, _cw_alarm({"unit": "Count"}))

	# An unknown unit, on either side, may be the published one.
	_cw_monitored({}, {"attrs": {"metric_name": "Changes", "namespace": "CIS"}, "unknowns": {"unit": true}})
	_cw_monitored({"attrs": {"metric_transformation": [{"name": "Changes", "namespace": "CIS"}]}, "unknowns": {"metric_transformation": [{"unit": true}]}}, _cw_alarm({"unit": "Bytes"}))
}

_leaf(selector, op, value) := {"_selector": selector, "_op": op, "_value": value}

_and(l, r) := {"_op": "&&", "_left": l, "_right": r}

_or(l, r) := {"_op": "||", "_left": l, "_right": r}

_mf(expr) := {"computed": {"filter_expr": expr}}

_clause(value) := {"selector": "$.eventName", "op": "=", "value": value}

test_cloudwatch_filter_has_clauses if {
	expr := _and(_leaf("$.eventName", "=", "\"A\""), _leaf("$.eventName", "!=", "'B'"))
	dd_policy.cloudwatch_filter_has_clauses(_mf(expr), [_clause("A")])
	dd_policy.cloudwatch_filter_has_clauses(_mf(expr), [_clause("A"), {"selector": "$.eventName", "op": "!=", "value": "B"}])
	not dd_policy.cloudwatch_filter_has_clauses(_mf(expr), [_clause("B")])
	not dd_policy.cloudwatch_filter_has_clauses(_mf(expr), [_clause("A"), _clause("C")])
	not dd_policy.cloudwatch_filter_has_clauses(_mf(expr), [{"selector": "$.eventSource", "op": "=", "value": "A"}])

	# A pattern the scanner could not parse has no clause.
	not dd_policy.cloudwatch_filter_has_clauses({"attrs": {"pattern": "ERROR"}}, [_clause("A")])
}

test_cloudwatch_filter_requires_clauses if {
	a := _leaf("$.eventName", "=", "A")
	b := _leaf("$.eventName", "=", "B")
	c := _leaf("$.eventName", "=", "C")
	dd_policy.cloudwatch_filter_requires_clauses(_mf(a), [_clause("A")])
	dd_policy.cloudwatch_filter_requires_clauses(_mf(_and(a, b)), [_clause("A"), _clause("B")])
	not dd_policy.cloudwatch_filter_requires_clauses(_mf(_or(a, b)), [_clause("A")])
	dd_policy.cloudwatch_filter_requires_clauses(_mf(_and(_or(a, b), c)), [_clause("C")])
	not dd_policy.cloudwatch_filter_requires_clauses(_mf(_and(_or(a, b), c)), [_clause("A")])

	# A clause on every alternative is required.
	dd_policy.cloudwatch_filter_requires_clauses(_mf(_or(_and(a, b), _and(c, a))), [_clause("A")])
	not dd_policy.cloudwatch_filter_requires_clauses(_mf(_or(_and(a, b), c)), [_clause("A")])
	dd_policy.cloudwatch_filter_requires_clauses(_mf(_and(_or(_and(a, b), _and(a, c)), b)), [_clause("A")])
	not dd_policy.cloudwatch_filter_requires_clauses(_mf(b), [_clause("A")])
}

test_cloudwatch_filter_accepts_each if {
	a := _leaf("$.eventName", "=", "A")
	b := _leaf("$.eventName", "=", "B")
	ec2 := {"selector": "$.eventSource", "op": "=", "value": "ec2.amazonaws.com"}
	guard := _leaf("$.eventSource", "=", "ec2.amazonaws.com")
	other := _leaf("$.eventSource", "=", "s3.amazonaws.com")
	dd_policy.cloudwatch_filter_accepts_each(_mf(_or(a, b)), [_clause("A"), _clause("B")], ec2)
	not dd_policy.cloudwatch_filter_accepts_each(_mf(_and(a, b)), [_clause("A")], ec2)
	not dd_policy.cloudwatch_filter_accepts_each(_mf(_or(a, b)), [_clause("A"), _clause("C")], ec2)

	# Behind the guard, but not behind another comparison.
	dd_policy.cloudwatch_filter_accepts_each(_mf(_and(guard, _or(a, b))), [_clause("A"), _clause("B")], ec2)
	not dd_policy.cloudwatch_filter_accepts_each(_mf(_and(other, _or(a, b))), [_clause("A")], ec2)

	# The guard alone accepts no clause.
	not dd_policy.cloudwatch_filter_accepts_each(_mf(guard), [_clause("A")], ec2)
}

test_principal_scoped_by_condition if {
	dd_policy.principal_scoped_by_condition({"Condition": {"StringEquals": {"aws:SourceAccount": "123456789012"}}})
	dd_policy.principal_scoped_by_condition({"Condition": {"ArnLike": {"aws:SourceArn": ["arn:aws:s3:::bucket"]}}})
	dd_policy.principal_scoped_by_condition({"Condition": {"ForAnyValue:StringEquals": {"aws:PrincipalOrgID": ["o-abc"]}}})
	dd_policy.principal_scoped_by_condition({"Condition": {
		"ForAllValues:StringEquals": {"aws:SourceVpce": ["vpce-1"]},
		"Null": {"aws:SourceVpce": "false"},
	}})
	not dd_policy.principal_scoped_by_condition({"Condition": {"ForAllValues:StringEquals": {"aws:SourceVpce": ["vpce-1"]}}})
	not dd_policy.principal_scoped_by_condition({"Condition": {"StringNotEquals": {"aws:SourceAccount": "123456789012"}}})
	not dd_policy.principal_scoped_by_condition({"Condition": {"StringEqualsIfExists": {"aws:SourceAccount": "123456789012"}}})
	not dd_policy.principal_scoped_by_condition({"Condition": {"Bool": {"aws:SecureTransport": "true"}}})
	not dd_policy.principal_scoped_by_condition({"Condition": {"StringEquals": {"aws:ResourceAccount": "123456789012"}}})
	not dd_policy.principal_scoped_by_condition({"Condition": {"StringLike": {"aws:SourceArn": "arn:aws:s3:::*"}}})
	not dd_policy.principal_scoped_by_condition({"Condition": {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}}})
	not dd_policy.principal_scoped_by_condition({"Condition": {"StringEquals": {"aws:PrincipalAccount": "${aws:PrincipalAccount}"}}})
	not dd_policy.principal_scoped_by_condition({"Condition": {"StringEquals": {"aws:PrincipalAccount": "anonymous"}}})
	not dd_policy.principal_scoped_by_condition({"Effect": "Allow"})
}

# P-3: service principals scope a wildcard principal, and CIDRs that together
# cover a whole address family do not.
test_principal_scoped_by_service_and_address_family if {
	dd_policy.principal_scoped_by_condition({"Condition": {"StringEquals": {"kms:CallerAccount": "123456789012"}}})
	dd_policy.principal_scoped_by_condition({"Condition": {"StringEquals": {"aws:PrincipalServiceName": "lambda.amazonaws.com"}}})
	dd_policy.principal_scoped_by_condition({"Condition": {"ForAnyValue:StringEquals": {"aws:PrincipalServiceNamesList": ["lambda.amazonaws.com"]}}})
	dd_policy.principal_scoped_by_condition({"Condition": {"IpAddress": {"aws:SourceIp": ["10.0.0.0/8"]}}})
	dd_policy.principal_scoped_by_condition({"Condition": {"IpAddress": {"aws:SourceIp": ["0.0.0.0/1"]}}})
	not dd_policy.principal_scoped_by_condition({"Condition": {"IpAddress": {"aws:SourceIp": ["0.0.0.0/1", "128.0.0.0/1"]}}})
	not dd_policy.principal_scoped_by_condition({"Condition": {"IpAddress": {"aws:VpcSourceIp": ["::/1", "8000::/1"]}}})
	dd_policy.principal_scoped_by_condition({"Condition": {"IpAddress": {"aws:VpcSourceIp": ["::/1", "10.0.0.0/8"]}}})
}

# P-9: one condition accessor, under either key case; a list value is read
# through the list normaliser, and an empty or null value scopes nothing.
test_principal_scoped_condition_accessor if {
	dd_policy.principal_scoped_by_condition({"condition": {"StringEquals": {"aws:SourceAccount": "123456789012"}}})
	not dd_policy.principal_scoped_by_condition({"Condition": {"StringEquals": {"aws:SourceAccount": []}}})
	not dd_policy.principal_scoped_by_condition({"Condition": {"StringEquals": {"aws:SourceAccount": null}}})
}

test_is_iam_policy_variable if {
	dd_policy.is_iam_policy_variable("${aws:PrincipalAccount}")
	dd_policy.is_iam_policy_variable("$${aws:username}")
	not dd_policy.is_iam_policy_variable("${aws_kms_key.example.arn}")
	not dd_policy.is_iam_policy_variable("${AWS::AccountId}")
	not dd_policy.is_iam_policy_variable("123456789012")
}

test_is_unrestricted_iam_account_condition if {
	dd_policy.is_unrestricted_iam_account_condition("stringequals", "aws:PrincipalAccount", "anonymous")
	dd_policy.is_unrestricted_iam_account_condition("stringequalsignorecase", "aws:principalaccount", "Anonymous")
	dd_policy.is_unrestricted_iam_account_condition("stringlike", "aws:PrincipalAccount", "anon*")
	dd_policy.is_unrestricted_iam_account_condition("stringlike", "aws:SourceAccount", "????????????")
	not dd_policy.is_unrestricted_iam_account_condition("stringequals", "aws:PrincipalAccount", "123456789012")
	not dd_policy.is_unrestricted_iam_account_condition("stringlike", "aws:PrincipalAccount", "[a-z]*")
	not dd_policy.is_unrestricted_iam_account_condition("stringlike", "aws:SourceArn", "????????????")
}

test_is_unrestricted_cidr if {
	dd_policy.is_unrestricted_cidr("0.0.0.0/0")
	dd_policy.is_unrestricted_cidr("::/0")
	not dd_policy.is_unrestricted_cidr("10.0.0.0/8")
}

test_wildcard_principal_path if {
	dd_policy.wildcard_principal_path({"Effect": "Allow", "Principal": {"AWS": "*"}}) == ["AWS"]
	dd_policy.wildcard_principal_path({"Effect": "Allow", "Principal": {"AWS": ["arn:aws:iam::123456789012:root", "*"], "Service": "*"}}) == ["AWS"]
	dd_policy.wildcard_principal_path({"Effect": "Allow", "Principal": {"Service": ["*"]}}) == ["Service"]
	dd_policy.wildcard_principal_path({"Effect": "Allow", "Principal": "*"}) == []
	dd_policy.wildcard_principal_path({"Effect": "Allow", "Principal": ["*"]}) == []
	not dd_policy.wildcard_principal_path({"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"}})
}

test_sensitive_port_ranges if {
	22 in dd_policy.sensitive_ports
	not 8443 in dd_policy.sensitive_ports
	dd_policy.range_has_sensitive_port(20, 25)
	dd_policy.range_has_sensitive_port(3389, 3389)
	not dd_policy.range_has_sensitive_port(8081, 8139)
	not dd_policy.range_has_sensitive_port(25, 20)
}

test_tcp_port_open_to_internet if {
	ingress := {"protocol": "tcp", "from_port": 20, "to_port": 25, "cidr_blocks": ["0.0.0.0/0"]}
	dd_policy.tcp_port_open_to_internet(ingress, 22)
	not dd_policy.tcp_port_open_to_internet(ingress, 80)

	# A TCP rule from 0 to 0 is port 0 only; all-protocol rules cover every port.
	not dd_policy.tcp_port_open_to_internet(object.union(ingress, {"from_port": 0, "to_port": 0}), 22)
	not dd_policy.tcp_port_open_to_internet(object.union(ingress, {"from_port": 0, "to_port": 0}), 80)
	dd_policy.tcp_port_open_to_internet(object.union(ingress, {"from_port": 0, "to_port": 0, "protocol": "-1"}), 22)
	not dd_policy.tcp_port_open_to_internet(object.union(ingress, {"cidr_blocks": ["10.0.0.0/8"]}), 22)

	# P-1: an all-protocol rule covers every port, whatever its ports say.
	dd_policy.tcp_port_open_to_internet(object.union(ingress, {"protocol": "-1", "from_port": 0, "to_port": 0}), 22)
	dd_policy.tcp_port_open_to_internet(object.union(ingress, {"protocol": "-1"}), 22)
	dd_policy.tcp_port_open_to_internet(object.union(ingress, {"protocol": "all"}), 22)
	dd_policy.tcp_port_open_to_internet(object.union(ingress, {"protocol": "*"}), 22)
	not dd_policy.tcp_port_open_to_internet(object.union(ingress, {"protocol": "udp"}), 22)
	not dd_policy.tcp_port_open_to_internet(object.union(ingress, {"protocol": "-1", "cidr_blocks": ["10.0.0.0/8"]}), 22)

	# P-1: the protocol is case-insensitive, and 6 is tcp.
	dd_policy.tcp_port_open_to_internet(object.union(ingress, {"protocol": "TCP"}), 22)
	dd_policy.tcp_port_open_to_internet(object.union(ingress, {"protocol": "6"}), 22)
	dd_policy.tcp_port_open_to_internet(object.union(ingress, {"protocol": 6}), 22)
	not dd_policy.tcp_port_open_to_internet(object.union(ingress, {"protocol": 17}), 22)

	# P-1: IPv6 ingress via ipv6_cidr_blocks.
	ipv6 := {"protocol": "TCP", "from_port": 22, "to_port": 22, "ipv6_cidr_blocks": ["::/0"]}
	dd_policy.tcp_port_open_to_internet(ipv6, 22)
	not dd_policy.tcp_port_open_to_internet(object.union(ipv6, {"ipv6_cidr_blocks": ["2001:db8::/32"]}), 22)
	not dd_policy.tcp_port_open_to_internet(object.union(ipv6, {"ipv6_cidr_blocks": ["::/0"], "from_port": 80, "to_port": 80}), 22)

	# P-2: 0 to 0 with all-protocol means every port.
	dd_policy.tcp_port_open_to_internet({"protocol": "-1", "from_port": 0, "to_port": 0, "cidr_blocks": ["0.0.0.0/0"]}, 22)
	acl := {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_block": "0.0.0.0/0", "action": "allow"}
	dd_policy.tcp_port_open_to_internet(acl, 22)
	not dd_policy.tcp_port_open_to_internet(object.union(acl, {"action": "deny"}), 22)
	acl_rule := {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_block": "0.0.0.0/0", "rule_action": "deny"}
	not dd_policy.tcp_port_open_to_internet(acl_rule, 22)
	dd_policy.tcp_port_open_to_internet(object.union(acl_rule, {"rule_action": "allow"}), 22)
	dd_policy.tcp_port_open_to_internet({"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": "10.0.0.0/8, 0.0.0.0/0"}, 22)
}

test_ip_protocols if {
	dd_policy.ip_protocols("-1") == ["TCP", "UDP", "ICMP"]
	dd_policy.ip_protocols("*") == ["TCP", "UDP", "ICMP"]
	dd_policy.ip_protocols("all") == ["TCP", "UDP", "ICMP"]
	dd_policy.ip_protocols("Tcp") == ["TCP"]
	dd_policy.ip_protocols("udp") == ["UDP"]
	dd_policy.ip_protocols("6") == ["TCP"]
	dd_policy.ip_protocols(17) == ["UDP"]
	not dd_policy.ip_protocols("icmp")
}

test_is_private_cidr if {
	dd_policy.is_private_cidr("10.1.2.3")
	dd_policy.is_private_cidr("172.16.0.0/16")
	dd_policy.is_private_cidr("192.168.1.0/24")
	not dd_policy.is_private_cidr("10.0.0.0/7")
	not dd_policy.is_private_cidr("8.8.8.8")
}

test_ipv4_number if {
	dd_policy.ipv4_number("0.0.0.0") == 0
	dd_policy.ipv4_number("10.0.1.2") == ((10 * 16777216) + 256) + 2
	dd_policy.ipv4_number("10.0.1.0") - dd_policy.ipv4_number("10.0.0.0") == 256
}

test_weak_ciphers if {
	"DES-CBC3-SHA" in dd_policy.weak_ciphers
	"TLS_RSA_WITH_RC4_128_MD5" in dd_policy.weak_ciphers
	"TLS_RSA_ARCFOUR_128_SHA1" in dd_policy.weak_ciphers
	not "ECDHE-RSA-AES128-GCM-SHA256" in dd_policy.weak_ciphers
	not "Protocol-TLSv1.2" in dd_policy.weak_ciphers
}

test_taggable_types if {
	"aws_s3_bucket" in dd_policy.aws_taggable_types
	not "aws_s3_bucket_policy" in dd_policy.aws_taggable_types
	"azurerm_storage_account" in dd_policy.azure_taggable_types
	"google_storage_bucket" in dd_policy.gcp_labelable_types
	not "google_storage_bucket_iam_member" in dd_policy.gcp_labelable_types
}

test_aws_privilege_escalation_actions if {
	"iam:PassRole" in dd_policy.aws_privilege_escalation_actions
	"iam:AttachRolePolicy" in dd_policy.aws_privilege_escalation_actions
	"sts:AssumeRole" in dd_policy.aws_privilege_escalation_actions
	"iam:*" in dd_policy.aws_privilege_escalation_actions
	not "iam:GetRole" in dd_policy.aws_privilege_escalation_actions
	not "s3:GetObject" in dd_policy.aws_privilege_escalation_actions
}

test_aws_privilege_escalation_managed_policies if {
	"AdministratorAccess" in dd_policy.aws_privilege_escalation_managed_policies
	"AmazonEKSClusterPolicy" in dd_policy.aws_privilege_escalation_managed_policies
	not "ReadOnlyAccess" in dd_policy.aws_privilege_escalation_managed_policies
	not "arn:aws:iam::aws:policy/AdministratorAccess" in dd_policy.aws_privilege_escalation_managed_policies
}

test_public_canned_acls if {
	"public-read" in dd_policy.public_canned_acls
	"public-read-write" in dd_policy.public_canned_acls
	not "private" in dd_policy.public_canned_acls
	not "authenticated-read" in dd_policy.public_canned_acls
}

test_azure_web_app_types if {
	"azurerm_app_service" in dd_policy.azure_web_app_types
	"azurerm_linux_web_app" in dd_policy.azure_web_app_types
	"azurerm_windows_web_app" in dd_policy.azure_web_app_types
	not "azurerm_linux_function_app" in dd_policy.azure_web_app_types
}

test_is_allow_requires_effect if {
	dd_policy.is_allow({"Effect": "Allow"})
	not dd_policy.is_allow({"Action": "s3:GetObject"})
	not dd_policy.is_allow({"Effect": "Deny"})
}

test_wildcard_principal_and_resource if {
	dd_policy.has_wildcard_principal({"Effect": "Allow", "Principal": "*"})
	dd_policy.has_wildcard_principal({"Effect": "Deny", "Principal": "*"})
	dd_policy.has_wildcard_resource({"Effect": "Allow", "Resource": "*"})
	dd_policy.has_wildcard_resource({"Effect": "Allow", "Resource": ["*"]})
	not dd_policy.has_wildcard_resource({"Effect": "Allow", "Resource": ["arn:aws:kms:us-east-1:123456789012:key/abc"]})
	dd_policy.has_wildcard_resource({"Effect": "Deny", "Resource": "*"})
	dd_policy.wildcard_principal_path({"Effect": "Allow", "Principal": {"Service": ["*"]}}) == ["Service"]
	dd_policy.wildcard_principal_path({"Effect": "Deny", "Principal": "*"}) == []
}

# A statement that omits Principal does not grant to any principal: identity
# policies omit it. Allow with NotPrincipal grants everyone but the listed ones.
test_grants_to_any_principal if {
	dd_policy.grants_to_any_principal({"Effect": "Allow", "Principal": "*"})
	dd_policy.grants_to_any_principal({"Effect": "Allow", "Principal": {"AWS": "*"}})
	dd_policy.grants_to_any_principal({"Effect": "Allow", "NotPrincipal": {"AWS": ["arn:aws:iam::123456789012:root"]}})
	not dd_policy.grants_to_any_principal({"Effect": "Deny", "Principal": "*"})
	not dd_policy.grants_to_any_principal({"Effect": "Deny", "NotPrincipal": {"AWS": ["arn:aws:iam::123456789012:root"]}})
	not dd_policy.grants_to_any_principal({"Effect": "Allow", "Action": ["es:*"]})
	not dd_policy.grants_to_any_principal({"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"}})
}

test_allows_action if {
	dd_policy.allows_action({"Effect": "Allow", "Action": ["s3:Get*"]}, "s3:GetObject")
	dd_policy.allows_action({"Effect": "Allow", "Action": "S3:GETOBJECT"}, "s3:GetObject")
	dd_policy.allows_action({"Effect": "Allow", "Action": "iam:*"}, "iam:PassRole")
	dd_policy.allows_action({"Effect": "Allow", "Action": "*"}, "iam:PassRole")
	not dd_policy.allows_action({"Action": "*"}, "iam:PassRole")
	not dd_policy.allows_action({"Effect": "Deny", "Action": "*"}, "s3:GetObject")
	not dd_policy.allows_action({"Effect": "Allow", "Action": "s3:GetBucketAcl"}, "s3:GetObject")
	not dd_policy.allows_action({"Effect": "Allow", "Action": "s3:GetObject"}, "s3:GetObjectAcl")

	# NotAction grants every action its patterns do not match.
	dd_policy.allows_action({"Effect": "Allow", "NotAction": "s3:PutObject"}, "s3:GetObject")
	not dd_policy.allows_action({"Effect": "Allow", "NotAction": ["s3:*"]}, "s3:GetObject")
}

# A glob names a family of actions: the statement grants some action of it when
# one of its patterns covers the family or is covered by it. This is the check
# for "any s3 action that starts with Delete" (s3:Delete*), which a single
# pattern such as s3:DeleteObject satisfies.
test_allows_action_family_globs if {
	dd_policy.allows_action({"Effect": "Allow", "Action": "s3:DeleteBucket"}, "s3:Delete*")
	dd_policy.allows_action({"Effect": "Allow", "Action": ["s3:Del*"]}, "s3:Delete*")
	dd_policy.allows_action({"Effect": "Allow", "Action": "*"}, "s3:Delete*")
	dd_policy.allows_action({"Effect": "Allow", "Action": "S3:*"}, "s3:Put*")
	not dd_policy.allows_action({"Effect": "Allow", "Action": "s3:GetObject"}, "s3:Delete*")
	not dd_policy.allows_action({"Effect": "Allow", "Action": "s3:Put*"}, "s3:Delete*")
	not dd_policy.allows_action({"Effect": "Deny", "Action": "s3:*"}, "s3:Delete*")
	not dd_policy.allows_action({"Effect": "Allow", "Action": "ec2:*"}, "s3:Delete*")
	dd_policy.allows_action({"Effect": "Allow", "NotAction": "s3:GetObject"}, "s3:Delete*")
	not dd_policy.allows_action({"Effect": "Allow", "NotAction": "s3:Delete*"}, "s3:Delete*")
}

# allows_all_actions: "*" or "<service>:*" only; a service "" accepts any service.
test_allows_all_actions if {
	dd_policy.allows_all_actions({"Effect": "Allow", "Action": ["*"]}, "")
	dd_policy.allows_all_actions({"Effect": "Allow", "Action": ["*"]}, "s3")
	dd_policy.allows_all_actions({"Effect": "Allow", "Action": "s3:*"}, "s3")
	dd_policy.allows_all_actions({"Effect": "Allow", "Action": ["S3:*"]}, "s3")
	dd_policy.allows_all_actions({"Effect": "Allow", "Action": "oss:*"}, "")
	not dd_policy.allows_all_actions({"Effect": "Allow", "Action": "s3:*"}, "ec2")
	not dd_policy.allows_all_actions({"Effect": "Allow", "Action": "s3:GetObject"}, "s3")
	not dd_policy.allows_all_actions({"Effect": "Allow", "Action": "s3:Get*"}, "s3")
	not dd_policy.allows_all_actions({"Effect": "Deny", "Action": "*"}, "")
	not dd_policy.allows_all_actions({"Action": "*"}, "")

	# NotAction grants every action of the service that it does not cover.
	dd_policy.allows_all_actions({"Effect": "Allow", "NotAction": "s3:PutObject"}, "s3")
	not dd_policy.allows_all_actions({"Effect": "Allow", "NotAction": "s3:*"}, "s3")
}

test_condition_values if {
	count(dd_policy.condition_values({"Condition": {"StringEquals": {"sts:ExternalId": "x"}}}, "StringEquals", "sts:ExternalId")) == 1
	dd_policy.condition_values({"Condition": {"Bool": {"aws:SecureTransport": ["true"]}}}, "Bool", "aws:SecureTransport") == ["true"]
	not dd_policy.condition_values({}, "Bool", "aws:MultiFactorAuthPresent")

	# IAM condition keys are case-insensitive: any case matches, and keys that
	# differ only in case list their values together. The operator keeps its case.
	dd_policy.condition_values({"Condition": {"Bool": {"aws:securetransport": "false"}}}, "Bool", "aws:SecureTransport") == ["false"]
	count(dd_policy.condition_values({"Condition": {"Bool": {"aws:SecureTransport": "true", "AWS:SECURETRANSPORT": "false"}}}, "Bool", "aws:securetransport")) == 2
	not dd_policy.condition_values({"Condition": {"bool": {"aws:SecureTransport": "true"}}}, "Bool", "aws:SecureTransport")
	not dd_policy.condition_values({"Condition": {"Bool": {"aws:SecureTransport": []}}}, "Bool", "aws:SecureTransport")
}

test_unscoped_statement if {
	# A condition that does not limit the caller, such as SecureTransport, leaves
	# the statement public. The Condition key is read under either case.
	dd_policy.unscoped_statement({"computed": {"policy_doc": {"Statement": [{"Effect": "Allow", "condition": {"Bool": {"aws:SecureTransport": "true"}}}]}}}, "policy_doc", 0)
	doc := {"Statement": [
		{"Effect": "Allow"},
		{"Effect": "Allow", "Condition": {"Bool": {"aws:SecureTransport": "true"}}},
		{"Effect": "Allow", "Condition": {"StringEquals": {"aws:SourceAccount": "123456789012"}}},
		{"Effect": "Allow", "Condition": {}},
		{"Effect": "Deny"},
	]}
	res := {"computed": {"policy_doc": doc}}
	dd_policy.unscoped_statement(res, "policy_doc", 0)
	dd_policy.unscoped_statement(res, "policy_doc", 1)
	not dd_policy.unscoped_statement(res, "policy_doc", 2)
	dd_policy.unscoped_statement(res, "policy_doc", 3)
	not dd_policy.unscoped_statement(res, "policy_doc", 4)

	# A Condition that is not known may limit the statement.
	unknown := {"computed": {"policy_doc": {"Statement": [{"Effect": "Allow"}]}}, "computed_unknowns": {"policy_doc": {"Statement": [{"Condition": true}]}}}
	not dd_policy.unscoped_statement(unknown, "policy_doc", 0)
}

test_action_matches_iam_globs if {
	dd_policy._action_matches("s3:Get*", "s3:GetObject")
	dd_policy._action_matches("S3:GETOBJECT", "s3:GetObject")
	dd_policy._action_matches("s3:Get?bject", "s3:GetObject")
	dd_policy._action_matches("s3:*", "s3:PutObject")
	dd_policy._action_matches("*", "kms:Decrypt")
	not dd_policy._action_matches("s3:Get*", "s3:PutObject")
	not dd_policy._action_matches("s3:GetBucketAcl", "s3:GetObject")
	not dd_policy._action_matches("s3:GetObject", "s3:GetObjectAcl")
	not dd_policy._action_matches("kms:*", "s3:GetObject")
}

test_names_action_any_effect if {
	dd_policy.names_action({"Effect": "Deny", "Action": "s3:*"}, "s3:GetObject")
	dd_policy.names_action({"Effect": "Allow", "Action": ["s3:GetObject"]}, "s3:Get*")
	dd_policy.names_action({"Effect": "Deny", "NotAction": "iam:*"}, "s3:GetObject")
	not dd_policy.names_action({"Effect": "Deny", "Action": "ec2:*"}, "s3:GetObject")
	not dd_policy.allows_action({"Effect": "Deny", "Action": "s3:*"}, "s3:GetObject")
}

test_is_deny if {
	dd_policy.is_deny({"Effect": "Deny"})
	not dd_policy.is_deny({"Effect": "Allow"})
	not dd_policy.is_deny({})
}

test_condition_is_compares_as_text if {
	dd_policy.condition_is({"Condition": {"Bool": {"aws:SecureTransport": false}}}, "Bool", "aws:SecureTransport", "false")
	dd_policy.condition_is({"Condition": {"Bool": {"aws:SecureTransport": "false"}}}, "Bool", "aws:SecureTransport", false)
	dd_policy.condition_is({"Condition": {"Bool": {"aws:SecureTransport": ["true"]}}}, "Bool", "aws:SecureTransport", true)
	not dd_policy.condition_is({"Condition": {"Bool": {"aws:SecureTransport": "true"}}}, "Bool", "aws:SecureTransport", false)
	not dd_policy.condition_is({}, "Bool", "aws:SecureTransport", false)
}

test_allows_wildcard if {
	dd_policy.allows_wildcard({"Effect": "Allow", "Action": "glue:*", "Principal": {"AWS": "arn:aws:iam::123456789012:root"}}, "glue")
	dd_policy.allows_wildcard({"Effect": "Allow", "Action": "glue:GetTable", "Principal": "*"}, "glue")
	not dd_policy.allows_wildcard({"Effect": "Allow", "Action": "glue:GetTable", "Principal": {"AWS": "arn:aws:iam::123456789012:root"}}, "glue")
	not dd_policy.allows_wildcard({"Effect": "Deny", "Action": "*", "Principal": "*"}, "glue")
}

test_port_spec_has_sensitive_port if {
	dd_policy.port_spec_has_sensitive_port("*")
	dd_policy.port_spec_has_sensitive_port("22")
	dd_policy.port_spec_has_sensitive_port("20-30")
	dd_policy.port_spec_has_sensitive_port("12345, 3389")
	not dd_policy.port_spec_has_sensitive_port("12345")
	not dd_policy.port_spec_has_sensitive_port("40000-40001")
}

test_allows_all_actions_of_every_service if {
	dd_policy.allows_all_actions({"Effect": "Allow", "Action": "*"}, "*")
	not dd_policy.allows_all_actions({"Effect": "Allow", "Action": "s3:*"}, "*")
	not dd_policy.allows_all_actions({"Effect": "Allow", "Action": "some:action"}, "*")
	not dd_policy.allows_all_actions({"Effect": "Allow", "NotAction": "iam:*"}, "*")
	dd_policy.allows_all_actions({"Effect": "Allow", "NotAction": "iam:*"}, "s3")
}
