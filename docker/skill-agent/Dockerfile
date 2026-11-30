# Build with scripts/build_skill_agent_image.py; both base image and runtime source are verified.
FROM probebox-skill-agent-base:1027b00b5e347f838a953a6788820eaa24d51a61a13570020011bb85b86ae598

ARG PROBEBOX_AGENT_RUNTIME_SHA256

LABEL org.probebox.skill-agent.version="0.1.0" \
      org.probebox.skill-agent.protocol="1" \
      org.probebox.skill-agent.base="probebox-skill-agent-base:1027b00b5e347f838a953a6788820eaa24d51a61a13570020011bb85b86ae598"

COPY agent_runtime.py /opt/probebox-agent.py
RUN test "$(sha256sum /opt/probebox-agent.py | cut -d ' ' -f 1)" = "$PROBEBOX_AGENT_RUNTIME_SHA256"
LABEL org.probebox.skill-agent.runtime-sha256="$PROBEBOX_AGENT_RUNTIME_SHA256"
USER 65532:65532
WORKDIR /work
ENTRYPOINT ["python", "-I", "/opt/probebox-agent.py"]
