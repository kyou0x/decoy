{{/* Shared helpers for the Decoy chart. */}}

{{- define "decoy.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "decoy.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "decoy.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/name: {{ include "decoy.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "decoy.selectorLabels" -}}
app.kubernetes.io/name: {{ include "decoy.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* dict "root" . "component" "api" */}}
{{- define "decoy.componentName" -}}
{{- printf "%s-%s" (include "decoy.fullname" .root) .component | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* dict "root" . "name" "api" -> ghcr.io/kyou0x/decoy/api:TAG */}}
{{- define "decoy.image" -}}
{{- printf "%s/%s/%s:%s" .root.Values.image.registry .root.Values.image.repository .name (default .root.Chart.AppVersion .root.Values.image.tag) -}}
{{- end -}}

{{- define "decoy.configName" -}}
{{- printf "%s-config" (include "decoy.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "decoy.secretName" -}}
{{- if .Values.secrets.existingSecret -}}
{{- .Values.secrets.existingSecret -}}
{{- else -}}
{{- printf "%s-secrets" (include "decoy.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{/* Address of the API service, used by sensors. */}}
{{- define "decoy.apiUrl" -}}
{{- printf "http://%s:%v" (include "decoy.componentName" (dict "root" . "component" "api")) .Values.api.port -}}
{{- end -}}

{{/*
Deployment for one component.
dict keys: root, component, image (short image name), uid, replicas, cfg (values block with resources),
command (list), fullImage (optional, overrides image), fsGroup (optional),
ports (list of {name, containerPort}), probe (map, rendered as liveness and readiness),
extraVolumeMounts / extraVolumes (raw lists),
env (list), secrets (bool, default true: mount the platform Secret and ConfigMap), readOnly (bool),
scratch (list of extra emptyDir mount paths)
*/}}
{{- define "decoy.workload" -}}
{{- $root := .root -}}
{{- $component := .component -}}
{{- $secrets := ne (.secrets | toString) "false" -}}
{{- $readOnly := true -}}
{{- if hasKey . "readOnly" -}}{{- $readOnly = .readOnly -}}{{- end -}}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ include "decoy.componentName" (dict "root" $root "component" $component) }}
  labels:
    {{- include "decoy.labels" $root | nindent 4 }}
    app.kubernetes.io/component: {{ $component }}
spec:
  {{- $hpa := index ($root.Values.autoscaling | default dict) $component | default dict }}
  {{- if not $hpa.enabled }}
  replicas: {{ .replicas | default 1 }}
  {{- end }}
  selector:
    matchLabels:
      {{- include "decoy.selectorLabels" $root | nindent 6 }}
      app.kubernetes.io/component: {{ $component }}
  template:
    metadata:
      labels:
        {{- include "decoy.selectorLabels" $root | nindent 8 }}
        app.kubernetes.io/component: {{ $component }}
    spec:
      {{- with $root.Values.imagePullSecrets }}
      imagePullSecrets:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      securityContext:
        {{- toYaml $root.Values.podSecurityContext | nindent 8 }}
        runAsUser: {{ .uid }}
        runAsGroup: {{ .uid }}
        {{- with .fsGroup }}
        fsGroup: {{ . }}
        {{- end }}
      {{- with .nodeSelector | default $root.Values.nodeSelector }}
      nodeSelector:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with $root.Values.tolerations }}
      tolerations:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with $root.Values.affinity }}
      affinity:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- if $root.Values.highAvailability.spreadAcrossNodes }}
      topologySpreadConstraints:
        {{- range $key := list "kubernetes.io/hostname" "topology.kubernetes.io/zone" }}
        - maxSkew: 1
          topologyKey: {{ $key }}
          whenUnsatisfiable: ScheduleAnyway
          labelSelector:
            matchLabels:
              {{- include "decoy.selectorLabels" $root | nindent 14 }}
              app.kubernetes.io/component: {{ $component }}
        {{- end }}
      {{- end }}
      containers:
        - name: {{ $component }}
          image: {{ if .fullImage }}{{ .fullImage | quote }}{{ else }}{{ include "decoy.image" (dict "root" $root "name" .image) | quote }}{{ end }}
          imagePullPolicy: {{ $root.Values.image.pullPolicy }}
          {{- with .command }}
          command:
            {{- toYaml . | nindent 12 }}
          {{- end }}
          {{- with .ports }}
          ports:
            {{- range . }}
            - name: {{ .name }}
              containerPort: {{ .containerPort }}
              {{- with .protocol }}
              protocol: {{ . }}
              {{- end }}
            {{- end }}
          {{- end }}
          {{- if $secrets }}
          envFrom:
            - configMapRef:
                name: {{ include "decoy.configName" $root }}
            - secretRef:
                name: {{ include "decoy.secretName" $root }}
          {{- end }}
          {{- with .env }}
          env:
            {{- toYaml . | nindent 12 }}
          {{- end }}
          securityContext:
            {{- toYaml $root.Values.securityContext | nindent 12 }}
            readOnlyRootFilesystem: {{ $readOnly }}
          resources:
            {{- toYaml .cfg.resources | nindent 12 }}
          {{- with .probe }}
          livenessProbe:
            {{- toYaml . | nindent 12 }}
          readinessProbe:
            {{- toYaml . | nindent 12 }}
          {{- end }}
          volumeMounts:
            - name: tmp
              mountPath: /tmp
            {{- range $i, $path := .scratch }}
            - name: scratch-{{ $i }}
              mountPath: {{ $path }}
            {{- end }}
            {{- with .extraVolumeMounts }}
            {{- toYaml . | nindent 12 }}
            {{- end }}
      volumes:
        - name: tmp
          emptyDir: {}
        {{- range $i, $path := .scratch }}
        - name: scratch-{{ $i }}
          emptyDir: {}
        {{- end }}
        {{- with .extraVolumes }}
        {{- toYaml . | nindent 8 }}
        {{- end }}
{{- end -}}

{{/* Service. dict keys: root, component, svc (values block with type, annotations), ports (list of {name, port, targetPort, protocol (default TCP)}) */}}
{{- define "decoy.service" -}}
apiVersion: v1
kind: Service
metadata:
  name: {{ include "decoy.componentName" (dict "root" .root "component" .component) }}
  labels:
    {{- include "decoy.labels" .root | nindent 4 }}
    app.kubernetes.io/component: {{ .component }}
  {{- with .svc.annotations }}
  annotations:
    {{- toYaml . | nindent 4 }}
  {{- end }}
spec:
  type: {{ .svc.type | default "ClusterIP" }}
  selector:
    {{- include "decoy.selectorLabels" .root | nindent 4 }}
    app.kubernetes.io/component: {{ .component }}
  ports:
    {{- range .ports }}
    - name: {{ .name }}
      port: {{ .port }}
      targetPort: {{ .targetPort }}
      protocol: {{ .protocol | default "TCP" }}
    {{- end }}
{{- end -}}

{{/* Env of the API and worker for the analytics plane: the ClickHouse reader password
from analytics.clickhouse.existingSecret. Renders a YAML list (empty when unused). */}}
{{- define "decoy.analyticsEnv" -}}
{{- $ch := .Values.analytics.clickhouse -}}
{{- if and .Values.analytics.enabled $ch.existingSecret -}}
- name: DECOY__CLICKHOUSE_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ $ch.existingSecret }}
      key: {{ $ch.passwordKey }}
{{- if $ch.maintenanceUser }}
- name: DECOY__CLICKHOUSE_MAINTENANCE_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ $ch.existingSecret }}
      key: {{ $ch.maintenancePasswordKey }}
{{- end }}
{{- else -}}
[]
{{- end -}}
{{- end -}}
