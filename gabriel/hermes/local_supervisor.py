"""Native Hermes decisions via a private stdin/stdout on-device inference bridge."""
import contextlib
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace

REVISION = "bf0203a794a07aac3ff764972ab9087baa4e4f4e"
MODEL = "apple/on-device"
SYSTEM = "You are Gabriel, the defensive blue team lead. Coordinate 13 specialists. Use only offered checks supported by evidence. Test alternative explanations and flag gaps. Choose one offered read-only review action. Return its zero-based index."
wire = sys.stdout


def send(**packet):
    print(json.dumps(packet), file=wire, flush=True)


def read():
    line = sys.stdin.buffer.readline(8193)
    if not line:
        raise EOFError
    if len(line) > 8192 or not line.endswith(b"\n"):
        raise ValueError("invalid frame")
    return json.loads(line)


def decide(agent_class, packet):
    from openai.types.chat import ChatCompletion

    prompt = packet["prompt"]
    expected = [dict(role="system", content=SYSTEM), dict(role="user", content=prompt)]
    outputs = []

    def completion(**body):
        if (
            outputs
            or body["messages"] != expected
            or body.get("tools")
            or body["model"] != MODEL
        ):
            raise ValueError(
                "unexpected model request",
                body["messages"] == expected,
                body.get("stream"),
                body["model"] == MODEL,
            )
        send(inference=body["messages"][1]["content"])
        index = read()["index"]
        if type(index) is not int or not 0 <= index < packet["count"]:
            raise ValueError("invalid decision")
        answer = json.dumps(dict(index=index))
        outputs.append(answer)
        if body.get("stream"):
            from openai.types.chat import ChatCompletionChunk
            import httpx

            class Stream:
                response = httpx.Response(
                    200, request=httpx.Request("POST", "http://127.0.0.1:9/stdio")
                )

                def close(self):
                    pass

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    self.close()

                def __iter__(self):
                    for delta, reason in [
                        (dict(role="assistant", content=answer), None),
                        ({}, "stop"),
                    ]:
                        yield ChatCompletionChunk.model_validate(
                            dict(
                                id="local-choice",
                                object="chat.completion.chunk",
                                created=1,
                                model=MODEL,
                                choices=[
                                    dict(index=0, finish_reason=reason, delta=delta)
                                ],
                            )
                        )

            return Stream()
        return ChatCompletion.model_validate(
            dict(
                id="local-choice",
                object="chat.completion",
                created=1,
                model=MODEL,
                choices=[
                    dict(
                        index=0,
                        finish_reason="stop",
                        message=dict(role="assistant", content=answer),
                    )
                ],
            )
        )

    class Client:
        chat = SimpleNamespace(completions=SimpleNamespace(create=completion))

        def with_options(self, **kwargs):
            return self

        def copy(self, **kwargs):
            return self

        def is_closed(self):
            return False

        def close(self):
            pass

    class Supervisor(agent_class):
        def _create_openai_client(self, *args, **kwargs):
            return Client()

    agent = Supervisor(
        base_url="http://127.0.0.1:9/v1",
        api_key="local-stdio",
        provider="custom",
        api_mode="chat_completions",
        model=MODEL,
        max_iterations=1,
        max_tokens=768,
        enabled_toolsets=[],
        save_trajectories=False,
        quiet_mode=True,
        verbose_logging=False,
        skip_context_files=True,
        load_soul_identity=False,
        skip_memory=True,
        skip_background_review=True,
        checkpoints_enabled=False,
        run_budget_seconds=45,
        platform="gabriel",
        request_overrides=dict(stream=False, temperature=0),
    )
    try:
        from agent.agent_init import set_config_context_length

        agent.client = Client()
        agent.tools = []
        agent.valid_tool_names = set()
        agent._persist_disabled = True
        set_config_context_length(agent, 65536)
        agent.context_compressor.context_length = 65536
        agent._build_system_prompt = lambda *args, **kwargs: SYSTEM
        agent._cached_system_prompt = agent._cached_system_prompt_static = SYSTEM
        result = agent.run_conversation(prompt, system_message=SYSTEM)
        if len(outputs) != 1 or result.get("final_response") != outputs[0]:
            raise ValueError("unbound decision")
        return json.loads(result["final_response"])["index"]
    finally:
        if hasattr(agent, "close"):
            agent.close()


def main():
    if (
        json.loads(Path("/etc/hermes/image-provenance.json").read_text())["revision"]
        != REVISION
        or json.loads(Path("/opt/hermes/install-stamp.json").read_text())["commit"]
        != REVISION
    ):
        raise ValueError("wrong runtime")
    Path(os.environ["HERMES_HOME"], "config.yaml").write_text(
        json.dumps(
            dict(
                model=dict(
                    default=MODEL,
                    provider="custom",
                    base_url="http://127.0.0.1:9/v1",
                    context_length=65536,
                )
            )
        )
    )
    sys.path.insert(0, "/opt/hermes")
    from run_agent import AIAgent
    import agent.conversation_loop as loop

    def fail(agent, api_error):
        raise ValueError("inference failed") from api_error

    loop.handle_api_error = fail
    send(ready=REVISION)
    serve(AIAgent)


def serve(agent_class):
    while True:
        try:
            packet = read()
        except EOFError:
            return
        if packet == {"close": True}:
            return
        send(decision=decide(agent_class, packet))


if __name__ == "__main__":
    try:
        with open(os.devnull, "w") as sink, contextlib.redirect_stdout(
            sink
        ), contextlib.redirect_stderr(sink):
            main()
    except Exception as exc:
        import traceback

        send(
            error=type(exc).__name__,
            lines=[
                f.lineno
                for f in traceback.extract_tb(exc.__traceback__)
                if f.filename == __file__
            ],
        )
        raise SystemExit(2)
