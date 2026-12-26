from colab_cli.common import state

sess = state.client.session
q = "name='Nur_v0.1_Cloud_Backup' and mimeType='application/vnd.google-apps.folder' and trashed=false"
r = sess.get("https://www.googleapis.com/drive/v3/files", params={"q": q, "fields": "files(id,name)"})
print("Search status:", r.status_code, r.text)
files = r.json().get("files", [])
if files:
    fid = files[0]["id"]
else:
    r2 = sess.post(
        "https://www.googleapis.com/drive/v3/files",
        json={"name": "Nur_v0.1_Cloud_Backup", "mimeType": "application/vnd.google-apps.folder"},
    )
    print("Create status:", r2.status_code, r2.text)
    fid = r2.json()["id"]
print("GDRIVE_FOLDER_ID:", fid)
