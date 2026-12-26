import urllib.request
import json
import sys

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

def query_ollama(prompt):
    url = "http://127.0.0.1:11434/api/generate"
    data = json.dumps({
        "model": "nur",
        "prompt": prompt,
        "stream": False
    }).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"}
    )

    print(f"Soru: {prompt}\n", flush=True)
    with urllib.request.urlopen(req, timeout=120) as resp:
        res = json.loads(resp.read().decode("utf-8"))
        response_text = res.get("response", "")
        print("=== NUR YANITI ===", flush=True)
        print(response_text, flush=True)
        print("==================", flush=True)
        
        with open("outputs/ollama_test_response.txt", "w", encoding="utf-8") as f:
            f.write(response_text)
            
        return response_text

if __name__ == "__main__":
    prompt = sys.argv[1] if len(sys.argv) > 1 else "Sen kimsin ve yeteneklerin neler?"
    query_ollama(prompt)
