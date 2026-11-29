# POEditor upload

`poeditor-upload` uploads an existing translation file. The caller handles
checkout, dependency installation, and extraction.

```yaml
- uses: norconsult-digital/.github/actions/poeditor-upload@main
  with:
    file: frontend/src/locale/messages.xlf
    project-id: ${{ vars.POEDITOR_PROJECT_ID }}
    api-key: ${{ secrets.POEDITOR_API_KEY }}
    overwrite: true # optional, defaults to true
```
