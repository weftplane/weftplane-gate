{{/* Standard Helm helpers for the weftplane-gate chart. */}}

{{- define "weftplane-gate.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{- define "weftplane-gate.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{ include "weftplane-gate.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "weftplane-gate.selectorLabels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- /* The policy-packs JSON rendered into the gate-packs ConfigMap (and
hashed for the rollout checksum). policyPacks may be a YAML list
([{name,mode,rules}]), the {"packs":[...]} envelope, or a raw JSON
string — a string is emitted verbatim so callers can supply their own
exact JSON; structured values are encoded with toJson. */}}
{{- define "weftplane-gate.policyPacksJSON" -}}
{{- if kindIs "string" .Values.policyPacks -}}
{{- .Values.policyPacks -}}
{{- else -}}
{{- toJson .Values.policyPacks -}}
{{- end -}}
{{- end }}

{{- /* Image reference: image.digest (sha256:<64 lowercase hex>) pins by
digest and ignores image.tag; malformed digests fail the render. Empty
digest keeps the tag (default v<appVersion>) form. */}}
{{- define "weftplane-gate.image" -}}
{{- $repo := .Values.image.repository -}}
{{- $digest := .Values.image.digest | default "" -}}
{{- if $digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" (toString $digest)) -}}
{{- fail (printf "image.digest must be sha256:<64 lowercase hex>, got %q" (toString $digest)) -}}
{{- end -}}
{{- printf "%s@%s" $repo (toString $digest) -}}
{{- else -}}
{{- printf "%s:%s" $repo (.Values.image.tag | default (printf "v%s" .Chart.AppVersion)) -}}
{{- end -}}
{{- end }}

{{- /* Exactly one policy source may be set: inline packs (rendered
ConfigMap), an existing ConfigMap, or an external file path. Ambiguity
is an install-time error rather than a silent precedence rule. */}}
{{- define "weftplane-gate.validatePolicySources" -}}
{{- $sources := list -}}
{{- if .Values.policyPacks }}{{ $sources = append $sources "policyPacks" }}{{ end -}}
{{- if .Values.policyPacksConfigMap }}{{ $sources = append $sources "policyPacksConfigMap" }}{{ end -}}
{{- if .Values.policyPacksFile }}{{ $sources = append $sources "policyPacksFile" }}{{ end -}}
{{- if gt (len $sources) 1 -}}
{{- fail (printf "weftplane-gate: policyPacks, policyPacksConfigMap, and policyPacksFile are mutually exclusive; set exactly one (got %s)" (join ", " $sources)) -}}
{{- end -}}
{{- end }}

{{- /* webhook.enabled must be a real boolean: a string like "false" is
truthy in template conditionals and would silently enable the VWC. */}}
{{- define "weftplane-gate.validateWebhookEnabled" -}}
{{- if not (kindIs "bool" .Values.webhook.enabled) -}}
{{- fail (printf "webhook.enabled must be a boolean (true/false), got %s" (kindOf .Values.webhook.enabled)) -}}
{{- end -}}
{{- end }}

{{- /* Strict CIDR validation for networkPolicy source/destination lists.
Accepts only <ip>/<prefix> with no whitespace or zone:
  IPv4: four decimal octets 0-255, prefix 0-32 (no leading zeros).
  IPv6: hex groups of 1-4 digits, at most one "::"; exactly 8 groups
        without "::", fewer than 8 with it; prefix 0-128.
A prefix length of 0 (any <addr>/0, not just 0.0.0.0/0) is a catch-all:
rejected unless the associated allowAny flag is true. Malformed entries
fail the render; empty lists stay valid (fail-closed: no rule rendered). */}}
{{- define "weftplane-gate.validateCIDR" -}}
{{- $c := .cidr -}}
{{- $listKey := .listKey -}}
{{- $allowAnyKey := .allowAnyKey -}}
{{- $allowAny := .allowAny -}}
{{- if or (regexMatch "\\s" $c) (contains "%" $c) (contains "[" $c) (contains "]" $c) -}}
{{- fail (printf "networkPolicy.%s: %q must not contain whitespace, a zone, or brackets" $listKey $c) -}}
{{- end -}}
{{- $parts := splitList "/" $c -}}
{{- if ne (len $parts) 2 -}}
{{- fail (printf "networkPolicy.%s: %q must be <ip>/<prefix>" $listKey $c) -}}
{{- end -}}
{{- $addr := index $parts 0 -}}
{{- $prefixStr := index $parts 1 -}}
{{- if or (eq $addr "") (eq $prefixStr "") -}}
{{- fail (printf "networkPolicy.%s: %q must be <ip>/<prefix>" $listKey $c) -}}
{{- end -}}
{{- if not (regexMatch "^(0|[1-9][0-9]{0,2})$" $prefixStr) -}}
{{- fail (printf "networkPolicy.%s: %q has a non-numeric, overlong, or leading-zero prefix length" $listKey $c) -}}
{{- end -}}
{{- $prefix := int $prefixStr -}}
{{- if regexMatch "^(0|[1-9][0-9]{0,2})(\\.(0|[1-9][0-9]{0,2})){3}$" $addr -}}
{{- range $o := splitList "." $addr -}}
{{- if gt (int $o) 255 -}}
{{- fail (printf "networkPolicy.%s: %q has an IPv4 octet outside 0-255" $listKey $c) -}}
{{- end -}}
{{- end -}}
{{- if gt $prefix 32 -}}
{{- fail (printf "networkPolicy.%s: %q has an IPv4 prefix outside 0-32" $listKey $c) -}}
{{- end -}}
{{- else if contains ":" $addr -}}
{{- $halves := splitList "::" $addr -}}
{{- if gt (len $halves) 2 -}}
{{- fail (printf "networkPolicy.%s: %q has more than one \"::\"" $listKey $c) -}}
{{- end -}}
{{- $groups := list -}}
{{- if eq (len $halves) 2 -}}
{{- $left := index $halves 0 -}}
{{- $right := index $halves 1 -}}
{{- if $left -}}
{{- $groups = concat $groups (splitList ":" $left) -}}
{{- end -}}
{{- if $right -}}
{{- $groups = concat $groups (splitList ":" $right) -}}
{{- end -}}
{{- if ge (len $groups) 8 -}}
{{- fail (printf "networkPolicy.%s: %q must have fewer than 8 explicit groups around \"::\"" $listKey $c) -}}
{{- end -}}
{{- else -}}
{{- $groups = splitList ":" $addr -}}
{{- if ne (len $groups) 8 -}}
{{- fail (printf "networkPolicy.%s: %q has %d IPv6 groups without \"::\" (want 8)" $listKey $c (len $groups)) -}}
{{- end -}}
{{- end -}}
{{- range $g := $groups -}}
{{- if not (regexMatch "^[0-9a-fA-F]{1,4}$" $g) -}}
{{- fail (printf "networkPolicy.%s: %q has an invalid IPv6 group %q" $listKey $c $g) -}}
{{- end -}}
{{- end -}}
{{- if gt $prefix 128 -}}
{{- fail (printf "networkPolicy.%s: %q has an IPv6 prefix outside 0-128" $listKey $c) -}}
{{- end -}}
{{- else -}}
{{- fail (printf "networkPolicy.%s: %q is not a valid IPv4 or IPv6 CIDR" $listKey $c) -}}
{{- end -}}
{{- if eq $prefix 0 -}}
{{- if not $allowAny -}}
{{- fail (printf "networkPolicy.%s: %q is a catch-all (/0) and requires networkPolicy.%s=true" $listKey $c $allowAnyKey) -}}
{{- end -}}
{{- end -}}
{{- end }}

{{- define "weftplane-gate.validateCIDRList" -}}
{{- $np := .root.Values.networkPolicy -}}
{{- $listKey := .listKey -}}
{{- $allowAnyKey := .allowAnyKey -}}
{{- $allowAny := index $np $allowAnyKey -}}
{{- if not (kindIs "bool" $allowAny) -}}
{{- fail (printf "networkPolicy.%s must be a boolean (true/false), got %s" $allowAnyKey (kindOf $allowAny)) -}}
{{- end -}}
{{- $list := index $np $listKey -}}
{{- if not (kindIs "slice" $list) -}}
{{- fail (printf "networkPolicy.%s must be a list of CIDR strings, got %s" $listKey (kindOf $list)) -}}
{{- end -}}
{{- range $cidr := $list -}}
{{- if not (kindIs "string" $cidr) -}}
{{- fail (printf "networkPolicy.%s entries must be CIDR strings, got %s" $listKey (kindOf $cidr)) -}}
{{- end -}}
{{- include "weftplane-gate.validateCIDR" (dict "cidr" $cidr "listKey" $listKey "allowAnyKey" $allowAnyKey "allowAny" $allowAny) -}}
{{- end -}}
{{- end }}
