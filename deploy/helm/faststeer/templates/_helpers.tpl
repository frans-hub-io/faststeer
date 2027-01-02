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

{{- define "faststeer.sealSecretName" -}}
{{- if .Values.sessionSeal.existingSecret -}}
{{- .Values.sessionSeal.existingSecret -}}
{{- else -}}
{{- printf "%s-seal" (include "faststeer.fullname" .) -}}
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

{{- define "faststeer.on" -}}
{{- $path := index . 1 -}}
{{- $v := (index . 0).Values -}}
{{- range splitList "." $path -}}
{{- $v = ternary (get (ternary $v dict (kindIs "map" $v)) .) "" (kindIs "map" $v) -}}
{{- end -}}
{{- $s := ternary "" (toString $v) (kindIs "invalid" $v) -}}
{{- if has $s (list "" "true") -}}true
{{- else if ne $s "false" -}}{{- fail (printf "%s must be true or false, got %q" $path $s) -}}
{{- end -}}
{{- end -}}

{{- define "faststeer.dnsNamespace" -}}
{{- default "kube-system" .Values.networkPolicy.sessions.dns.namespace -}}
{{- end -}}

{{- define "faststeer.dnsLabels" -}}
{{- default (dict "k8s-app" "kube-dns") .Values.networkPolicy.sessions.dns.podLabels | toYaml -}}
{{- end -}}

{{- define "faststeer.validationActions" -}}
{{- default (list "Deny") .Values.security.admissionPolicy.validationActions | toYaml -}}
{{- end -}}

{{- define "faststeer.sealKey" -}}
{{- default "seal-key" .Values.sessionSeal.key -}}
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
{{- if and (include "faststeer.on" (list . "security.requireSeparateSessionsNamespace")) (eq (include "faststeer.sessionsNamespace" .) .Release.Namespace) -}}
{{- fail "session pods run in the release namespace: anyone who can create workloads or read pods there controls every session. Set sessions.namespace to a separate namespace (recommended), or set security.requireSeparateSessionsNamespace=false to accept the shared layout" -}}
{{- end -}}
{{- if and (include "faststeer.on" (list . "security.requireTrustedProxies")) (or .Values.ingress.enabled .Values.httpRoute.enabled) (empty .Values.config.server.trustedProxies) -}}
{{- fail "ingress.enabled or httpRoute.enabled needs config.server.trustedProxies: the addresses (CIDRs) from which the ingress or gateway connects to the broker. Without them every client has the address of the proxy and they all share one failure limit, and the audit log does not show who connected. Set security.requireTrustedProxies=false to accept this, for example when the proxy keeps the client address" -}}
{{- end -}}
{{- if not (kindIs "invalid" .Values.security.requireImageDigests) -}}
{{- if include "faststeer.on" (list . "security.requireImageDigests") -}}
{{- include "faststeer.requireDigests" . -}}
{{- end -}}
{{- end -}}
{{- if .Values.networkPolicy.sessions.ipv6 -}}
{{- $sp := .Values.networkPolicy.sessions -}}
{{- $v6 := include "faststeer.splitCIDRs" (default list $sp.clusterCIDRs) | fromJson -}}
{{- $sv6 := include "faststeer.splitCIDRs" (default list $sp.serviceCIDRs) | fromJson -}}
{{- $nv6 := include "faststeer.splitCIDRs" (default list $sp.nodeCIDRs) | fromJson -}}
{{- if or (empty $v6.v6) (empty $sv6.v6) (empty $nv6.v6) -}}
{{- fail "networkPolicy.sessions.ipv6 needs IPv6 CIDRs in clusterCIDRs, serviceCIDRs and nodeCIDRs so that pods, services and nodes stay unreachable from sessions" -}}
{{- end -}}
{{- end -}}
{{- if and .Values.oidc.enabled (or (empty .Values.oidc.issuer) (empty .Values.oidc.clientId) (empty .Values.oidc.existingSecret)) -}}
{{- fail "oidc.issuer, oidc.clientId and oidc.existingSecret are required when oidc.enabled is true" -}}
{{- end -}}
{{- if and .Values.tokens.static .Values.tokens.existingSecret -}}
{{- fail "tokens.static and tokens.existingSecret are mutually exclusive" -}}
{{- end -}}
{{- range .Values.teams -}}
{{- if hasKey . "warmPool" -}}
{{- fail (printf "teams[%s].warmPool is not allowed: warm pods carry no team; set config.defaults.warmPool" .name) -}}
{{- end -}}
{{- end -}}
{{- if and .Values.config.sessions (hasKey .Values.config.sessions "sealKeyFile") -}}
{{- fail "config.sessions.sealKeyFile is set by the chart from sessionSeal; use sessionSeal.existingSecret and sessionSeal.key" -}}
{{- end -}}
{{- range list "networkPolicy.sessions.enabled" "networkPolicy.broker.enabled" "security.admissionPolicy.secrets" "security.admissionPolicy.lookalikePods.enabled" "security.admissionPolicy.sessionAccess.enabled" "oidc.bindIdentity" -}}
{{- $_ := include "faststeer.on" (list $ .) -}}
{{- end -}}
{{- if and .Values.fastproof.url (not .Values.fastproof.existingSecret) -}}
{{- fail "fastproof.url needs fastproof.existingSecret with the FastProof API token" -}}
{{- end -}}
{{- end -}}

{{- define "faststeer.bytes" -}}
{{- $q := ternary (toString (int64 .)) (toString .) (or (kindIs "float64" .) (kindIs "int64" .) (kindIs "int" .)) -}}
{{- $units := dict "" 1 "m" 0.001 "k" 1000 "M" 1000000 "G" 1000000000 "T" 1000000000000 "Ki" 1024 "Mi" 1048576 "Gi" 1073741824 "Ti" 1099511627776 "P" 1000000000000000 "Pi" 1125899906842624 "E" 1000000000000000000 "Ei" 1152921504606846976 -}}
{{- $unit := regexFind "[A-Za-z]*$" $q -}}
{{- $number := trimSuffix $unit $q -}}
{{- if and (hasKey $units $unit) (regexMatch "^[0-9]+([.][0-9]+)?$" $number) -}}
{{- mulf (float64 $number) (float64 (get $units $unit)) | floor | min 1152921504606846976 | int64 -}}
{{- else -}}{{- fail (printf "resources.limits.memory %q is not a quantity the chart can read: use a number with Mi or Gi" $q) -}}{{- end -}}
{{- end -}}

{{- define "faststeer.messageMemory" -}}
{{- $limits := default dict .Values.config.limits -}}
{{- $cdp := default dict .Values.config.cdp -}}
{{- $quantity := (default dict (default dict .Values.resources).limits).memory -}}
{{- $memory := int64 0 -}}
{{- if $quantity -}}{{- $memory = include "faststeer.bytes" $quantity | int64 -}}{{- end -}}
{{- $set := int64 (default 0 $limits.messageMemoryBytes) -}}
{{- if and (not $set) $memory -}}
{{- $client := int64 (default 16777216 $cdp.maxClientMessageBytes) -}}
{{- $set = min 17179869184 (max 33554432 (mul 2 $client) (div (mul $memory 3) 8)) -}}
{{- end -}}
{{- if and $memory (gt (mul $set 4) (mul $memory 3)) -}}
{{- fail (printf "the broker keeps up to %d bytes of messages in memory (config.limits.messageMemoryBytes, at least twice config.cdp.maxClientMessageBytes), which does not fit resources.limits.memory: raise the memory limit to at least %d bytes or lower these settings" $set (div (add (mul $set 4) 2) 3)) -}}
{{- end -}}
{{- if $set -}}{{- $set -}}{{- end -}}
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
{{- if and (eq $k "fqdn") (hasPrefix "*" $.rule.fqdn) (not (contains "." (trimPrefix "*." $.rule.fqdn))) -}}
{{- fail (printf "teams[%s].egress.allow: fqdn wildcard %q needs at least two labels after the wildcard" $.team.name $.rule.fqdn) -}}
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

{{- define "faststeer.requireDigests" -}}
{{- if not .Values.image.digest -}}
{{- fail "security.requireImageDigests needs image.digest" -}}
{{- end -}}
{{- $images := list -}}
{{- range .Values.config.playwright.versions -}}
{{- $images = concat $images (list .image .serverImage) -}}
{{- end -}}
{{- $images = append $images (default "" (default dict .Values.config.cdp).image) -}}
{{- $images = append $images .Values.prepull.toolImage -}}
{{- $images = concat $images .Values.prepull.extraImages -}}
{{- range $images -}}
{{- if not (contains "@sha256:" (default "" .)) -}}
{{- fail (printf "security.requireImageDigests: image %q has no @sha256 digest" (default "" .)) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "faststeer.splitCIDRs" -}}
{{- $v4 := list -}}
{{- $v6 := list -}}
{{- range . -}}
{{- if contains ":" . -}}{{- $v6 = append $v6 . -}}{{- else -}}{{- $v4 = append $v4 . -}}{{- end -}}
{{- end -}}
{{- dict "v4" (uniq $v4) "v6" (uniq $v6) | toJson -}}
{{- end -}}

{{- define "faststeer.egressExcept" -}}
{{- $sp := .Values.networkPolicy.sessions -}}
{{- $v4 := $sp.deniedCIDRs -}}
{{- if kindIs "invalid" $v4 -}}
{{- $v4 = list "0.0.0.0/8" "10.0.0.0/8" "100.64.0.0/10" "127.0.0.0/8" "169.254.0.0/16" "172.16.0.0/12" "192.0.0.0/24" "192.168.0.0/16" "198.18.0.0/15" "224.0.0.0/4" "240.0.0.0/4" -}}
{{- end -}}
{{- $v6 := $sp.deniedCIDRsV6 -}}
{{- if kindIs "invalid" $v6 -}}
{{- $v6 = list "::/128" "::1/128" "::ffff:0:0/96" "64:ff9b::/96" "64:ff9b:1::/48" "100::/64" "2001::/32" "2002::/16" "fc00::/7" "fe80::/10" "ff00::/8" -}}
{{- end -}}
{{- $always := list "168.63.129.16/32" "::/96" "::ffff:0:0:0/96" "fec0::/10" -}}
{{- $all := concat $v4 $v6 $always (default (list) $sp.clusterCIDRs) (default (list) $sp.serviceCIDRs) (default (list) $sp.nodeCIDRs) -}}
{{- include "faststeer.splitCIDRs" $all -}}
{{- end -}}

{{- define "faststeer.sessionPorts" -}}
{{- $sp := .Values.networkPolicy.sessions -}}
{{- toJson (uniq (append (default (list) $sp.ports) (default 6665 $sp.cdpPort))) -}}
{{- end -}}

{{- define "faststeer.ipv4Int" -}}
{{- $o := splitList "." . -}}
{{- add (mul (int64 (index $o 0)) 16777216) (mul (int64 (index $o 1)) 65536) (mul (int64 (index $o 2)) 256) (int64 (index $o 3)) -}}
{{- end -}}

{{- define "faststeer.cidr4Within" -}}
{{- $p := splitList "/" .parent -}}
{{- $c := splitList "/" .child -}}
{{- $pl := int (index $p 1) -}}
{{- $cl := int (index $c 1) -}}
{{- if ge $cl $pl -}}
{{- $block := int64 1 -}}
{{- range until (sub 32 $pl | int) -}}{{- $block = mul $block 2 -}}{{- end -}}
{{- $pi := include "faststeer.ipv4Int" (index $p 0) | int64 -}}
{{- $ci := include "faststeer.ipv4Int" (index $c 0) | int64 -}}
{{- if eq (div $pi $block) (div $ci $block) -}}true{{- end -}}
{{- end -}}
{{- end -}}

{{- define "faststeer.admissionEnabled" -}}
{{- $e := .Values.security.admissionPolicy.enabled -}}
{{- if eq (toString $e) "auto" -}}
{{- if not (.Capabilities.APIVersions.Has "admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy") -}}
{{- fail "security.admissionPolicy.enabled is auto, but Helm sees no ValidatingAdmissionPolicy API (helm template does not ask a cluster). Set it to true, which every supported Kubernetes version serves, or to false to install without the admission policies" -}}
{{- end -}}
true
{{- else -}}{{- include "faststeer.on" (list . "security.admissionPolicy.enabled") -}}{{- end -}}
{{- end -}}
