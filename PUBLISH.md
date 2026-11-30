# 发布到 GitHub

目标仓库：**`china-Esc/DSH-Money_066`**（新建）

> 我没能直接推：这台机器上**没有任何 GitHub 凭据**（无 `gh` CLI、无 SSH key、`.credentials.yaml` 里只有 DeepSeek 的 key、git 也没有 credential helper）。所以下面是给你一条能直接粘的路径。

## 方式一：脚本（推荐）

```powershell
# 1) 建一个 classic token，勾 repo 权限：https://github.com/settings/tokens
$env:GITHUB_TOKEN = "ghp_xxxxxxxxxxxxxxxx"

# 2) 跑脚本（会在不存在时自动建仓、提交、推送，推完自动把 token 从 remote 摘掉）
cd E:\DSH\dsh-money066
powershell -ExecutionPolicy Bypass -File .\publish.ps1
```

想建私有仓库：

```powershell
powershell -ExecutionPolicy Bypass -File .\publish.ps1 -Private
```

脚本会打印 `https://github.com/china-Esc/DSH-Money_066`。

## 方式二：纯 git 手动

```powershell
# 先在网页上建好空仓库 DSH-Money_066（不要勾 README / .gitignore）

cd E:\DSH\dsh-money066
git init
git symbolic-ref HEAD refs/heads/main
git add -A
git -c user.name="TokenAi" -c user.email="tokenai@users.noreply.github.com" commit -m "feat: DSH-Money_066 v1.0.0"
git remote add origin https://github.com/china-Esc/DSH-Money_066.git
git push -u origin main
```

推送时会弹浏览器登录，或让你输入用户名 + **token 当密码**。

## 方式三：只打包，你自己传

```powershell
cd E:\DSH
Compress-Archive -Path .\dsh-money066\* -DestinationPath .\dsh-money066-v1.0.0.zip -Force
```

然后网页上传 zip 解压后提交。

---

## 推完怎么装

```powershell
# 从 tarball 装（推荐，不改你的依赖）
dsh plugin --profile desktop add https://github.com/china-Esc/DSH-Money_066/archive/refs/heads/main.tar.gz

# 或先 clone 再按本地路径装
git clone https://github.com/china-Esc/DSH-Money_066.git D:\plugins\dsh-money066
dsh plugin --profile desktop add D:\plugins\dsh-money066
```

装完**重启宿主**，模型侧就会多出 `m66_*` 共 47 个工具。

---

## 发布前自检（已在本机跑过）

```
node test/plugin-check.mjs   → 23 通过 / 0 失败
node test/smoke.mjs          → 91 通过 / 0 失败
node test/mcp-check.mjs      → 24 通过 / 0 失败
```

如果你改了代码，发布前重跑一遍 `npm test`。
