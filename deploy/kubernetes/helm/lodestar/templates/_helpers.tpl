{{- define "lodestar.name" -}}{{ .Chart.Name }}{{- end -}}
{{- define "lodestar.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}{{ .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else -}}{{ printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- end -}}
{{- define "lodestar.labels" -}}
app.kubernetes.io/name: {{ include "lodestar.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}
{{- define "lodestar.selector" -}}
app.kubernetes.io/name: {{ include "lodestar.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "lodestar.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}{{ default (include "lodestar.fullname" .) .Values.serviceAccount.name }}
{{- else -}}{{ default "default" .Values.serviceAccount.name }}{{- end -}}
{{- end -}}
{{- define "lodestar.image" -}}
{{- if .Values.image.digest -}}{{ printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else -}}{{ printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}{{- end -}}
{{- end -}}
{{- define "lodestar.secretName" -}}
{{- default (printf "%s-secrets" (include "lodestar.fullname" .)) .Values.secrets.existingSecret -}}
{{- end -}}
{{- define "lodestar.adminSecretName" -}}
{{- default (printf "%s-db-admin" (include "lodestar.fullname" .)) .Values.database.migrate.existingSecret -}}
{{- end -}}
{{/* The migration Job runs whenever PostgreSQL is configured through database.host. */}}
{{- define "lodestar.migrateEnabled" -}}
{{- if and .Values.database.migrate.enabled .Values.database.host -}}true{{- end -}}
{{- end -}}

{{/* Environment shared by the API and the scheduler. Secrets are files under /run/secrets/lodestar. */}}
{{- define "lodestar.env" -}}
- {name: LODESTAR_CONFIG, value: {{ .Values.config.path | quote }}}
- {name: LODESTAR_NO_DOTENV, value: "1"}
- {name: LODESTAR_SECRETS_DIR, value: /run/secrets/lodestar}
- {name: LODESTAR_REPORTS_DIR, value: /tmp/reports}
- {name: LODESTAR_AUTH_MAX_FAILURES, value: {{ .Values.auth.maxFailures | quote }}}
- {name: LODESTAR_AUTH_WINDOW_SECONDS, value: {{ .Values.auth.windowSeconds | quote }}}
{{- with .Values.database.host }}
- {name: LODESTAR_DB_HOST, value: {{ . | quote }}}
- {name: LODESTAR_DB_PORT, value: {{ $.Values.database.port | quote }}}
- {name: LODESTAR_DB_NAME, value: {{ $.Values.database.name | quote }}}
- {name: LODESTAR_DB_USER, value: {{ $.Values.database.user | quote }}}
- {name: LODESTAR_DB_SSLMODE, value: {{ $.Values.database.sslmode | quote }}}
{{- end }}
{{- with .Values.objectStorage.dropUrl }}
- {name: LODESTAR_DROP_URL, value: {{ . | quote }}}
{{- end }}
{{- with .Values.objectStorage.reportsUrl }}
- {name: LODESTAR_REPORTS_URL, value: {{ . | quote }}}
{{- end }}
{{- with .Values.objectStorage.s3EndpointUrl }}
- {name: LODESTAR_S3_ENDPOINT_URL, value: {{ . | quote }}}
{{- end }}
{{- range $k, $v := .Values.env }}
- {name: {{ $k }}, value: {{ $v | quote }}}
{{- end }}
{{- with .Values.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{- define "lodestar.volumes" -}}
- name: tmp
  emptyDir: {sizeLimit: 512Mi}
- name: secrets
{{- if .Values.secrets.csi.enabled }}
  csi:
    driver: secrets-store.csi.k8s.io
    readOnly: true
    volumeAttributes: {secretProviderClass: {{ required "secrets.csi.secretProviderClass" .Values.secrets.csi.secretProviderClass | quote }}}
{{- else }}
  secret: {secretName: {{ include "lodestar.secretName" . }}, defaultMode: 0400}
{{- end }}
{{- if .Values.config.inline }}
- name: config
  configMap: {name: {{ include "lodestar.fullname" . }}-config}
{{- end }}
{{- with .Values.drops.volume }}
- name: drops
{{ toYaml . | indent 2 }}
{{- end }}
{{- end -}}

{{- define "lodestar.volumeMounts" -}}
- {name: tmp, mountPath: /tmp}
- {name: secrets, mountPath: /run/secrets/lodestar, readOnly: true}
{{- if .Values.config.inline }}
- {name: config, mountPath: {{ .Values.config.path }}, subPath: lodestar.yaml, readOnly: true}
{{- end }}
{{- if .Values.drops.volume }}
- {name: drops, mountPath: /app/data/drop, readOnly: true}
{{- end }}
{{- end -}}

{{- define "lodestar.podSpecCommon" -}}
serviceAccountName: {{ include "lodestar.serviceAccountName" . }}
automountServiceAccountToken: {{ .Values.serviceAccount.automountServiceAccountToken }}
securityContext: {{ toYaml .Values.podSecurityContext | nindent 2 }}
{{- with .Values.imagePullSecrets }}
imagePullSecrets: {{ toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.nodeSelector }}
nodeSelector: {{ toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations: {{ toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.affinity }}
affinity: {{ toYaml . | nindent 2 }}
{{- end }}
{{- end -}}
