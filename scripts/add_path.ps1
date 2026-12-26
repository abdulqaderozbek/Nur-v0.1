$ollamaPath = "C:\Users\Kadir\AppData\Local\Programs\Ollama"
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$ollamaPath*") {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$ollamaPath", "User")
    Write-Host "Ollama path added to User PATH successfully."
} else {
    Write-Host "Ollama path already in User PATH."
}
