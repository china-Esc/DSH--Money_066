# 一键发布到 GitHub。用法：
#   $env:GITHUB_TOKEN = "ghp_xxx"        # 需要 repo 权限
#   powershell -ExecutionPolicy Bypass -File .\publish.ps1
#
# 可选参数：
#   -Owner china-Esc   -Repo DSH-Money_066   -Token <token>   -Private
param(
  [string]$Owner = "china-Esc",
  [string]$Repo  = "DSH-Money_066",
  [string]$Token = $env:GITHUB_TOKEN,
  [switch]$Private
)

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

if (-not $Token) {
  Write-Host "缺少 token。先执行：`$env:GITHUB_TOKEN = 'ghp_xxx'" -ForegroundColor Yellow
  Write-Host "token 需要 repo 权限（classic）或 Contents+Administration:write（fine-grained）。" -ForegroundColor Yellow
  exit 1
}

$api = "https://api.github.com"
$headers = @{
  Authorization          = "Bearer $Token"
  Accept                 = "application/vnd.github+json"
  "X-GitHub-Api-Version" = "2022-11-28"
  "User-Agent"           = "money066-publisher"
}

function Invoke-Gh($method, $path, $body) {
  $p = @{ Method = $method; Uri = "$api$path"; Headers = $headers; ErrorAction = "Stop" }
  if ($body) { $p.Body = ($body | ConvertTo-Json -Depth 10); $p.ContentType = "application/json" }
  try { return Invoke-RestMethod @p } catch {
    $msg = $_.Exception.Message
    if ($_.ErrorDetails.Message) { $msg = $_.ErrorDetails.Message }
    throw "GitHub API $method $path 失败：$msg"
  }
}

Write-Host "[1/5] 校验 token" -ForegroundColor Cyan
$me = Invoke-Gh GET "/user"
Write-Host "      身份：$($me.login)"

Write-Host "[2/5] 检查仓库 $Owner/$Repo" -ForegroundColor Cyan
$exists = $true
try { Invoke-Gh GET "/repos/$Owner/$Repo" | Out-Null } catch { $exists = $false }

if (-not $exists) {
  Write-Host "      不存在，创建中…"
  $body = @{
    name        = $Repo
    description = "DSH-Money_066 — DeepSeek Harness 作战台账插件：SQLite 台账 + 三档范围守卫 + 凭据加密 + 资产图谱 + 6角色 + 技能体检 + DAG 编排 + 补丁引擎 + GUI + 46个原生工具"
    private     = [bool]$Private
    has_issues  = $true
    has_wiki    = $false
  }
  $created = Invoke-Gh POST "/user/repos" $body
  Write-Host "      已创建：$($created.html_url)" -ForegroundColor Green
} else {
  Write-Host "      已存在，将推送覆盖" -ForegroundColor Yellow
}

Write-Host "[3/5] 本地 git 初始化与提交" -ForegroundColor Cyan
if (-not (Test-Path ".git")) { git init | Out-Null }
git symbolic-ref HEAD refs/heads/main
git add -A | Out-Null
$staged = (git diff --cached --name-only | Measure-Object -Line).Lines
if ($staged -gt 0) {
  git -c user.name="TokenAi" -c user.email="tokenai@users.noreply.github.com" `
      commit -m "feat: DSH-Money_066 v1.0.0 — 作战台账插件（台账/加密/图谱/角色/体检/编排/补丁/GUI/42个原生工具）" | Out-Null
  Write-Host "      提交了 $staged 个文件"
} else {
  Write-Host "      没有新变更"
}

Write-Host "[4/5] 配置远端" -ForegroundColor Cyan
$remote = "https://x-access-token:$Token@github.com/$Owner/$Repo.git"
$existing = git remote get-url origin 2>$null
if ($existing) { git remote set-url origin $remote } else { git remote add origin $remote }

Write-Host "[5/5] 推送" -ForegroundColor Cyan
git push -u origin main 2>&1 | ForEach-Object { "      $_" }

# 推完把 token 从 remote 里摘掉，避免留在 .git/config 明文
git remote set-url origin "https://github.com/$Owner/$Repo.git"

Write-Host ""
Write-Host "完成：https://github.com/$Owner/$Repo" -ForegroundColor Green
Write-Host "安装：dsh plugin --profile desktop add https://github.com/$Owner/$Repo/archive/refs/heads/main.tar.gz" -ForegroundColor Gray
