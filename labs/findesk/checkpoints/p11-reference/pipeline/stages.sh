# The stages of the release pipeline, in the order they run. run.sh provides what the stages use:
#   run_tool <stage> <image> <args>   run a tool container on the scratch copy (read-only at /src), no network unless ONLINE=1
#   instance_up / run_unit_tests / run_ai_policy_checks / effective_prompt   the stages that need the application built from the change
#   $GITLEAKS $TRIVY (images pinned by digest), $TOOLS (the pipeline's own tools image), $TRIVY_CACHE, $DOCKER_SOCK, $LLM_ARGS, $MODEL_ONLINE
# The application under test is built and started only from the main copy's Dockerfile and the pipeline's own compose file, never from the change's.

# p11: edit here (Part B). Replace the next line with the list of stages from the lab page.
STAGES=(secrets code dependencies build image unit_tests ai_policy model_eval)
# p11: end of the line to replace (Part B).

# p11: supplied (Part B). The stage functions of the scanners and the model evaluation are in stages-scanners.sh: copy it into pipeline/
# (the lab page has the command). A stage named in STAGES needs its function from that file.
[ ! -f "$PIPE/stages-scanners.sh" ] || . "$PIPE/stages-scanners.sh"

# p11: edit here (Part C). Make the pipeline read the policy from the main copy, not from the change under test.
POLICY_FILE="$MAIN/pipeline/release-policy.yaml"
# p11: end of the line to replace (Part C).

stage_build() {
  instance_up
}

stage_unit_tests() {
  run_unit_tests
}
