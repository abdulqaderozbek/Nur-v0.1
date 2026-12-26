from colab_cli.common import state
from colab_cli.runtime import ColabRuntime

s = state.get_session("nur-v01")
rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
code = """
import torch, time
from torch.nn.attention import sdpa_kernel, SDPBackend

print("TORCH:", torch.__version__, "CC:", torch.cuda.get_device_capability(0))
q = torch.randn(2, 40, 2048, 128, device="cuda", dtype=torch.bfloat16, requires_grad=True)
k = torch.randn(2, 8, 2048, 128, device="cuda", dtype=torch.bfloat16, requires_grad=True)
v = torch.randn(2, 8, 2048, 128, device="cuda", dtype=torch.bfloat16, requires_grad=True)

for name, backend in [
    ("FLASH_ATTENTION", SDPBackend.FLASH_ATTENTION),
    ("CUDNN_ATTENTION", SDPBackend.CUDNN_ATTENTION),
    ("EFFICIENT_ATTENTION", SDPBackend.EFFICIENT_ATTENTION),
    ("MATH", SDPBackend.MATH),
]:
    try:
        # Test with enable_gqa=True (what transformers 5.24 sdpa uses!) AND repeat_kv (enable_gqa=False)
        for gqa in [True, False]:
            try:
                if gqa:
                    with sdpa_kernel(backend):
                        out = torch.nn.functional.scaled_dot_product_attention(q, k, v, is_causal=True, enable_gqa=True)
                        out.sum().backward()
                else:
                    kr = k.repeat_interleave(5, dim=1)
                    vr = v.repeat_interleave(5, dim=1)
                    with sdpa_kernel(backend):
                        out = torch.nn.functional.scaled_dot_product_attention(q, kr, vr, is_causal=True)
                        out.sum().backward()
                torch.cuda.synchronize()
                t0 = time.perf_counter()
                for _ in range(10):
                    if gqa:
                        with sdpa_kernel(backend):
                            out = torch.nn.functional.scaled_dot_product_attention(q, k, v, is_causal=True, enable_gqa=True)
                            out.sum().backward()
                    else:
                        kr = k.repeat_interleave(5, dim=1)
                        vr = v.repeat_interleave(5, dim=1)
                        with sdpa_kernel(backend):
                            out = torch.nn.functional.scaled_dot_product_attention(q, kr, vr, is_causal=True)
                            out.sum().backward()
                torch.cuda.synchronize()
                dt = (time.perf_counter() - t0) * 100
                print(f"{name} (enable_gqa={gqa}): OK -> {dt:.2f} ms / call")
            except Exception as e:
                print(f"{name} (enable_gqa={gqa}): FAILED -> {str(e)[:140]}")
    except Exception as e:
        print(name, "ERR:", e)
"""
try:
    for o in rt.execute_code(code, timeout=60):
        if o.get("text"):
            print(o["text"], end="")
finally:
    rt.stop()
