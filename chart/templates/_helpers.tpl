{{/* Standard Helm helpers for the weftplane-registry chart. */}}

{{- define "weftplane-registry.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{- define "weftplane-registry.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{ include "weftplane-registry.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "weftplane-registry.selectorLabels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "weftplane-registry.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "weftplane-registry.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end }}

{{- define "weftplane-registry.verificationRootsSecret" -}}
{{- if .Values.verification.existingSecret -}}
{{- .Values.verification.existingSecret -}}
{{- else if or .Values.verification.fulcioRoot .Values.verification.rekorPubKey .Values.verification.keyring .Values.verification.identity -}}
{{- .Values.verification.secretName | default "verification-roots" -}}
{{- end -}}
{{- end }}
