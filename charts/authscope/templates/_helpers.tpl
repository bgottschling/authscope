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
