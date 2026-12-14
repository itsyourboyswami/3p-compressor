# Publishing 3P Compressor on GitHub

This guide takes the folder from your computer to a GitHub repository with working CI badges and automatic
download builds. It takes about 10 minutes.

> ⚠️ **Public or private?** The code is under a proprietary licence (see [LICENSE](../LICENSE)). A **public** repo
> lets anyone read the source, and the licence only forbids *using* it. If you want vendors to see it only after
> they contact you, make the repo **private** and invite them as collaborators. Everything below works for both.

---

## 1. Install the tools (once)

| Tool | Get it |
|---|---|
| Git | <https://git-scm.com/downloads> (Windows: "Git for Windows") |
| GitHub CLI (optional, makes step 3 one command) | <https://cli.github.com> |

Tell Git who you are:

```sh
git config --global user.name  "Pankaj KC"
git config --global user.email "thisispankajkc@gmail.com"
```

## 2. Put your GitHub username in the badges

The README badges use the placeholder `YOUR_GITHUB_USER`. Replace it with your username. If you choose a repo name
other than `3p-compressor`, replace that too.

**Linux / macOS / Git Bash:**
```sh
sed -i 's/YOUR_GITHUB_USER/your-username/g' README.md
```
**Windows PowerShell:**
```powershell
(Get-Content README.md) -replace 'YOUR_GITHUB_USER','your-username' | Set-Content README.md
```

## 3. Create the repository and push

Open a terminal **inside the `3p-compressor` folder**.

### Option A: GitHub CLI (fastest)
```sh
gh auth login                                   # once
git init -b main
git add .
git commit -m "3P Compressor 18.48.0"
gh repo create 3p-compressor --public --source=. --push \
   --description "Lossless file compressor: 5 modes, JPEG & WAV models, CLI + Windows app + C library"
```
Use `--private` instead of `--public` for a private repo.

### Option B: the website
1. Go to <https://github.com/new>.
2. Repository name: `3p-compressor`. Choose Public or Private.
3. **Do not** tick "Add a README", ".gitignore" or "license" (this folder already has them).
4. Click **Create repository**, then run:

```sh
git init -b main
git add .
git commit -m "3P Compressor 18.48.0"
git remote add origin https://github.com/YOUR_GITHUB_USER/3p-compressor.git
git push -u origin main
```

When Git asks for a password, use a **personal access token** (GitHub → Settings → Developer settings → Tokens),
not your account password.

After the push, the **Actions** tab starts the CI build (Linux + Windows). A green check means the badge turns green.

## 4. Publish the first release (download files)

```sh
git tag v18.48.0
git push origin v18.48.0
```

The *Release* workflow builds the Windows `.zip` and the Linux `.tar.gz` and attaches them to a new release on the
**Releases** page. This takes about 5–10 minutes. For later versions, update the version in `CMakeLists.txt`, add
a section to `docs/CHANGELOG.md`, commit, and push a new tag.

> If the release step fails with "Resource not accessible by integration", go to **Settings → Actions → General →
> Workflow permissions**, select **Read and write permissions** and save. Then re-run the job.

## 5. Make the repo page look good

On the repo's main page, click the ⚙️ next to **About**:

- **Description:** `Lossless file compressor: 5 modes, JPEG & WAV models, CLI + Windows app + C library`
- **Website:** `https://pankajkc.com.np`
- **Topics:** `compression` `lossless-compression` `compressor` `jpeg` `wav` `cpp17` `c-library` `cli` `windows` `linux`

Under **Settings → General → Social preview**, upload a 1280×640 image. You can make one from
`docs/assets/banner.svg` by opening it in a browser and taking a screenshot.

## 6. What is (and isn't) uploaded

`.gitignore` keeps build output out of the repo: `dist/`, `obj/`, `build/`, `*.exe`, `*.a`, `*.so*`. Users get
ready-made programs from the **Releases** page, which CI builds. Check before your first push:

```sh
git status --short        # should list only source files, docs and scripts
```

## Everyday workflow

```sh
git add -A
git commit -m "Describe the change"
git push                  # CI builds and tests it
```
