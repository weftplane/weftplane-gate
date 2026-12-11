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
