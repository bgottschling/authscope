{{- define "authscope.labels" -}}
app.kubernetes.io/name: authscope
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Values.image.tag | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "authscope.selector" -}}
app.kubernetes.io/name: authscope
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/* The prober gets its own name, so the lab's Service and Deployment selectors never match it. */}}
{{- define "authscope.proberSelector" -}}
app.kubernetes.io/name: authscope-prober
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "authscope.proberLabels" -}}
{{ include "authscope.proberSelector" . }}
app.kubernetes.io/part-of: authscope
app.kubernetes.io/version: {{ .Values.image.tag | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}
