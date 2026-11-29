# POEditor upload

`poeditor-upload` uploads the project's complete English source-term file and
updates English (`en`) translations. It synchronizes the entire project's terms:
terms absent from the file are deleted, so do not upload a partial file.
The caller handles checkout, dependency installation, and extraction.

```yaml
- uses: norconsult-digital/.github/actions/poeditor-upload@main
  with:
    file: frontend/src/locale/messages.xlf
    project-id: ${{ vars.POEDITOR_PROJECT_ID }}
    api-key: ${{ secrets.POEDITOR_API_KEY }}
    overwrite: true # optional, defaults to true
```
