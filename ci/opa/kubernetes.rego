# OPA policy run by conftest in CI on the rendered Helm chart (shift-left twin of Kyverno).
package main

workloads := {"Deployment", "StatefulSet", "DaemonSet", "Job"}

pod := input.spec.template.spec if input.kind in workloads

containers contains c if some c in pod.containers

containers contains c if some c in pod.initContainers

name := sprintf("%s/%s", [input.kind, input.metadata.name])

deny contains sprintf("%s: pod must set runAsNonRoot", [name]) if {
	pod
	not pod.securityContext.runAsNonRoot
}

deny contains sprintf("%s: pod must use the RuntimeDefault seccomp profile", [name]) if {
	pod
	not pod.securityContext.seccompProfile.type == "RuntimeDefault"
}

deny contains sprintf("%s: container %s allows privilege escalation", [name, c.name]) if {
	some c in containers
	not c.securityContext.allowPrivilegeEscalation == false
}

deny contains sprintf("%s: container %s must drop ALL capabilities", [name, c.name]) if {
	some c in containers
	not drops_all(c)
}

drops_all(c) if "ALL" in c.securityContext.capabilities.drop

deny contains sprintf("%s: container %s needs cpu and memory limits", [name, c.name]) if {
	some c in containers
	not limits_set(c)
}

limits_set(c) if {
	c.resources.limits.cpu
	c.resources.limits.memory
}

deny contains sprintf("%s: service must stay inside the cluster (ClusterIP)", [name]) if {
	input.kind == "Service"
	input.spec.type in {"NodePort", "LoadBalancer"}
}
