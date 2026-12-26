from colab_cli.common import state
from colab_cli.contents import ContentsClient
from colab_cli.runtime import ColabRuntime

s = state.get_session("nur-v01")
cc = ContentsClient(s)
cc.upload(
    r"c:\Users\Kadir\Desktop\ai\colab_pipeline\append_identity_and_multiturn_boost.py",
    "content/append_identity_and_multiturn_boost.py",
)
rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
try:
    outs = rt.execute_code(
        "import subprocess\n"
        "print(subprocess.check_output(['python3', '/content/append_identity_and_multiturn_boost.py'], text=True))\n"
        "print(subprocess.check_output(['python3', '/content/check_synth_breakdown.py'], text=True))\n",
        timeout=90,
    )
    for o in outs:
        if o.get("text"):
            print(o["text"], end="")
finally:
    rt.stop()
