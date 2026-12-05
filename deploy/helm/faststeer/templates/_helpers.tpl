{{- define "faststeer.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "faststeer.fullname" -}}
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

{{- define "faststeer.labels" -}}
app.kubernetes.io/name: {{ include "faststeer.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: faststeer
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "faststeer.selector" -}}
app.kubernetes.io/name: {{ include "faststeer.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: broker
{{- end -}}

{{- define "faststeer.image" -}}
{{- $tag := default .Chart.AppVersion .Values.image.tag -}}
{{- if .Values.image.digest -}}
{{- printf "%s:%s@%s" .Values.image.repository $tag .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository $tag -}}
{{- end -}}
{{- end -}}

{{- define "faststeer.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "faststeer.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- required "serviceAccount.name is required when serviceAccount.create is false" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "faststeer.sessionsNamespace" -}}
{{- default .Release.Namespace .Values.sessions.namespace -}}
{{- end -}}

{{- define "faststeer.sessionServiceAccountName" -}}
{{- default "faststeer-session" .Values.sessions.serviceAccount.name -}}
{{- end -}}

{{- define "faststeer.sessionInstance" -}}
{{- $s := default dict .Values.config.sessions -}}
{{- default .Release.Name $s.instance -}}
{{- end -}}

{{- define "faststeer.httpPort" -}}
{{- $s := default dict .Values.config.server -}}
{{- regexFind "[0-9]+$" (default "0.0.0.0:8080" $s.listen) -}}
{{- end -}}

{{- define "faststeer.metricsPort" -}}
{{- $s := default dict .Values.config.server -}}
{{- regexFind "[0-9]+$" (default "0.0.0.0:9090" $s.metricsListen) -}}
{{- end -}}

{{- define "faststeer.tokensSecretName" -}}
{{- if .Values.tokens.existingSecret -}}
{{- .Values.tokens.existingSecret -}}
{{- else -}}
{{- printf "%s-tokens" (include "faststeer.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "faststeer.tokensEnabled" -}}
{{- if or .Values.tokens.existingSecret .Values.tokens.static -}}true{{- end -}}
{{- end -}}

{{- define "faststeer.terminationGrace" -}}
{{- if .Values.terminationGracePeriodSeconds -}}
{{- .Values.terminationGracePeriodSeconds -}}
{{- else -}}
{{- $s := default dict .Values.config.server -}}
{{- add (int (default 300 $s.shutdownGraceSeconds)) 30 -}}
{{- end -}}
{{- end -}}

{{- define "faststeer.validate" -}}
{{- if not (and .Values.config.server .Values.config.server.publicUrl) -}}
{{- fail "config.server.publicUrl is required" -}}
{{- end -}}
{{- if not .Values.teams -}}
{{- fail "teams must define at least one team" -}}
{{- end -}}
{{- if not (or (include "faststeer.tokensEnabled" .) .Values.oidc.enabled) -}}
{{- fail "configure tokens.existingSecret, tokens.static or oidc.enabled: the broker needs a way to authenticate clients" -}}
{{- end -}}
{{- if and .Values.sessions.createNamespace (eq (include "faststeer.sessionsNamespace" .) .Release.Namespace) -}}
{{- fail "sessions.createNamespace needs sessions.namespace different from the release namespace" -}}
{{- end -}}
{{- if and .Values.oidc.enabled (or (empty .Values.oidc.issuer) (empty .Values.oidc.clientId) (empty .Values.oidc.existingSecret)) -}}
{{- fail "oidc.issuer, oidc.clientId and oidc.existingSecret are required when oidc.enabled is true" -}}
{{- end -}}
{{- if and .Values.tokens.static .Values.tokens.existingSecret -}}
{{- fail "tokens.static and tokens.existingSecret are mutually exclusive" -}}
{{- end -}}
{{- end -}}

{{- define "faststeer.storeIsKube" -}}
{{- $p := default dict .Values.config.platform -}}
{{- if eq (default "kube" $p.store) "kube" -}}true{{- end -}}
{{- end -}}

{{- define "faststeer.teamInternet" -}}
{{- $e := default dict .team.egress -}}
{{- if hasKey $e "internet" -}}
{{- if $e.internet -}}true{{- end -}}
{{- else if .root.Values.networkPolicy.sessions.egress.internet -}}true{{- end -}}
{{- end -}}

{{- define "faststeer.teamPolicyName" -}}
{{- printf "%s-t-%s" (.root | include "faststeer.fullname" | trunc 28 | trimSuffix "-") .team.name -}}
{{- end -}}

{{- define "faststeer.teamSelector" -}}
faststeer.franshub.io/session: "true"
faststeer.franshub.io/instance: {{ include "faststeer.sessionInstance" .root | quote }}
faststeer.franshub.io/team: {{ .team.name | quote }}
{{- end -}}

{{- define "faststeer.netPorts" -}}
{{- if . -}}
ports:
  {{- range . }}
  - port: {{ . }}
    protocol: TCP
  {{- end }}
{{- end }}
{{- end -}}

{{- define "faststeer.ruleKind" -}}
{{- $n := 0 -}}
{{- $k := "" -}}
{{- range $key := list "cidr" "fqdn" "namespace" -}}
{{- if get $.rule $key -}}{{- $n = add $n 1 -}}{{- $k = $key -}}{{- end -}}
{{- end -}}
{{- if ne (int $n) 1 -}}
{{- fail (printf "teams[%s].egress.allow entries need exactly one of cidr, fqdn or namespace" $.team.name) -}}
{{- end -}}
{{- if and (hasKey $.rule "podSelector") (ne $k "namespace") -}}
{{- fail (printf "teams[%s].egress.allow: podSelector is only valid with namespace" $.team.name) -}}
{{- end -}}
{{- if and (eq $k "fqdn") (not $.root.Values.networkPolicy.cilium.enabled) -}}
{{- fail (printf "teams[%s].egress.allow: fqdn rules need networkPolicy.cilium.enabled" $.team.name) -}}
{{- end -}}
{{- $k -}}
{{- end -}}

{{- define "faststeer.hasFqdn" -}}
{{- $found := "" -}}
{{- range (default dict .team.egress).allow -}}
{{- if .fqdn -}}{{- $found = "true" -}}{{- end -}}
{{- end -}}
{{- $found -}}
{{- end -}}
