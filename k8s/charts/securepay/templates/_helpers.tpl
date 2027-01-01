{{/* Pod-level hardening shared by every workload (Pod Security Standard: restricted) */}}
{{- define "sp.podSecurity" -}}
automountServiceAccountToken: false
enableServiceLinks: false
runtimeClassName: securepay-runc
{{- end }}

{{- define "sp.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end }}

{{- define "sp.secretEnv" -}}
- name: {{ .name }}
  valueFrom:
    secretKeyRef:
      name: {{ .secret }}
      key: {{ .name }}
{{- end }}
