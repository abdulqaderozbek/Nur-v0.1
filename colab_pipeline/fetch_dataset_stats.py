import os
from colab_cli.common import state
from colab_cli.contents import ContentsClient

s = state.get_session("nur-v01")
cc = ContentsClient(s)
os.makedirs(r"c:\Users\Kadir\Desktop\ai\outputs\reports_v01", exist_ok=True)
local_p = r"c:\Users\Kadir\Desktop\ai\outputs\reports_v01\dataset_stats_v01.json"
cc.download("content/nur_v01/dataset_stats_v01.json", local_p)
with open(local_p, encoding="utf-8") as f:
    print(f.read())
