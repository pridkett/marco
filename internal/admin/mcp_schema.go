package admin

import (
	"encoding/json"
	"fmt"
)

func objectSchema(definition string) json.RawMessage {
	base := `{"type":"object","additionalProperties":false`
	if definition != "" {
		base += "," + definition
	}
	return json.RawMessage(base + "}")
}

func pagedSchema(properties string, defaultPage, maxPage int) json.RawMessage {
	return objectSchema(fmt.Sprintf(`"properties":{%s,"limit":{"type":"integer","minimum":1,"maximum":%d,"default":%d}}`,
		properties, maxPage, defaultPage))
}

const dashboardSchema = `"properties":{
	"range":{"type":"string","enum":["15m","1h","24h"],"default":"24h"}
}`

const historyProperties = `
	"client":{"type":"string","description":"One or more comma-separated IPs or anonymized client IDs."},
	"question":{"type":"string","description":"Case-insensitive substring of the DNS name."},
	"outcome":{"type":"string","description":"Outcome such as blocked, upstream blocked, allowed, cache hit, local dns, or NXDOMAIN."},
	"type":{"type":"string","description":"DNS question type, such as A, AAAA, or TYPE65."},
	"after":{"type":"string","format":"date-time","description":"Inclusive RFC 3339 lower time bound."},
	"until":{"type":"string","format":"date-time","description":"Exclusive RFC 3339 upper time bound."},
	"before":{"type":"integer","minimum":0,"description":"Use the next cursor from a previous response."}`

const previewSchema = `"required":["client","question"],"properties":{
	"client":{"type":"string","description":"IPv4 or IPv6 address whose policy to evaluate."},
	"question":{"type":"string","description":"DNS name or HTTP(S) URL."},
	"type":{"type":"string","default":"A","description":"DNS type such as A, AAAA, PTR, or HTTPS."}
}`

const devicesProperties = `
	"id":{"type":"string","description":"Look up an exact device ID."},
	"search":{"type":"string","description":"Substring of a name, device ID, MAC, address, network or group."},
	"controller":{"type":"string","description":"Exact controller ID."},
	"site":{"type":"string","description":"Exact site ID."},
	"presence":{"type":"string","enum":["connected","absent","manual","legacy"]},
	"after":{"type":"string","description":"Use the next cursor from a previous response."}`

const policyPatchSchema = `"required":["revision"],"properties":{
	"revision":{"type":"integer","minimum":1,"description":"Current revision returned by get_policies."},
	"default":{"$ref":"#/$defs/policy","description":"Replace the default policy."},
	"groups":{"type":"object","description":"Replace listed groups by key. A null value removes a group.",
		"additionalProperties":{"anyOf":[{"$ref":"#/$defs/policy"},{"type":"null"}]}},
	"assignments":{"type":"array","description":"Replace the full CIDR assignment list. Use [] to clear.",
		"items":{"type":"object","additionalProperties":false,"required":["prefix"],"properties":{
			"prefix":{"type":"string"},"device":{"type":"string"},"group":{"type":"string"},"policy":{"$ref":"#/$defs/policy"}
		}}},
	"services":{"type":"object","description":"Replace custom service definitions by key. A null value removes an override.",
		"additionalProperties":{"anyOf":[{"$ref":"#/$defs/service"},{"type":"null"}]}}
},"$defs":{
	"policy":{"type":"object","additionalProperties":false,"properties":{
		"mode":{"type":"string","enum":["","filtered","unfiltered","local-only","deny-all"]},
		"pool":{"type":"string"},
		"rules":{"type":"array","items":{"$ref":"#/$defs/rule"}},
		"services":{"type":"array","items":{"type":"string"},"description":"Omit to inherit. Use [] to clear."},
		"subscriptions":{"type":"array","items":{"type":"string"},"description":"Omit to inherit. Use [] to clear."}
	}},
	"rule":{"type":"object","additionalProperties":false,"required":["name"],"properties":{
		"id":{"type":"string"},"name":{"type":"string"},"suffix":{"type":"boolean"},"allow":{"type":"boolean"}
	}},
	"service":{"type":"object","additionalProperties":false,"required":["version"],"properties":{
		"version":{"type":"string"},
		"domains":{"type":"array","items":{"$ref":"#/$defs/rule"}},
		"rules":{"type":"array","items":{"type":"string"}}
	}}
}`

const dnsRecordsProperties = `
	"name":{"type":"string","description":"Case-insensitive substring of the record name."},
	"type":{"type":"string","description":"Exact record type (A, AAAA, CNAME or PTR)."},
	"after":{"type":"integer","minimum":0,"description":"Use the next cursor from a previous response."}`

const dnsRecordsPatchSchema = `"required":["revision"],
"properties":{
	"revision":{"type":"integer","minimum":1,"description":"Current revision returned by list_dns_records."},
	"upsert":{"type":"array","maxItems":1000,"description":"Replace a CNAME by name. For A, AAAA and PTR, add or update a value. To change an address, delete the old value in this call.",
		"items":{"type":"object","additionalProperties":false,"required":["name","type","value"],"properties":{
			"name":{"type":"string"},"type":{"type":"string","enum":["A","AAAA","CNAME","PTR"]},"value":{"type":"string"},
			"ttl":{"type":"integer","minimum":0,"maximum":4294967295,"default":0,"description":"Seconds. Zero uses the static TTL."},
			"public":{"type":"boolean","default":false,"description":"Allow public target resolution for a CNAME."}
		}}},
	"delete":{"type":"array","maxItems":1000,"description":"Remove the given value or omit value to remove every record of that name and type.",
		"items":{"type":"object","additionalProperties":false,"required":["name","type"],"properties":{
			"name":{"type":"string"},"type":{"type":"string","enum":["A","AAAA","CNAME","PTR"]},"value":{"type":"string","minLength":1}
		}}}
}`

const dnsSuppressionsProperties = `
	"after":{"type":"integer","minimum":0,"description":"Use the next cursor from a previous response."}`

const dnsSuppressionSchema = `{"type":"object","additionalProperties":false,"minProperties":1,"properties":{
			"name":{"type":"string","description":"A single label such as printer matches the client's name in any zone. A full name matches only that name."},
			"address":{"type":"string","description":"IPv4 or IPv6 address."}
		}}`

const dnsSuppressionsPatchSchema = `"required":["revision"],
"properties":{
	"revision":{"type":"integer","minimum":1,"description":"Current revision returned by list_dns_suppressions."},
	"add":{"type":"array","maxItems":1000,"description":"Rules to add. Give a name, an address, or both to match only that pair. An existing rule is left as it is.",
		"items":` + dnsSuppressionSchema + `},
	"delete":{"type":"array","maxItems":1000,"description":"Rules to remove, with the same name and address as listed.",
		"items":` + dnsSuppressionSchema + `}
}`
