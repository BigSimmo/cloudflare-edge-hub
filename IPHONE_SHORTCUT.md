# 1-Tap iPhone Voice-to-Task (`josh-edge-hub`)

Use Apple Shortcuts to dictate a non-clinical operational or personal task straight to `POST https://edge.joshsimpson.me/api/voice-note`, where Cloudflare Workers AI transcribes the audio (`@cf/openai/whisper-large-v3-turbo`), checks it against the WA Health / clinical privacy policy, structures `{ title, body, priority }`, and queues it into `inbox` (or `paperclip`).

> **Privacy hard line:** Never dictate patient identifiers, UMRNs, Medicare numbers, clinical notes, or WA Health mail. Any clinical/WA Health phrase is hard-blocked (`400 blocked_clinical_policy`) before task creation.

## 4-Step Apple Shortcut Setup

1. **Record Audio**
   - Add action: **Record Audio** (`Quality: Normal`, `Start Recording: Immediately`, `Finish Recording: On Tap`).
2. **Base64 Encode**
   - Add action: **Base64 Encode** (`Input: Recorded Audio`, `Line Breaks: None`).
3. **Get Contents of URL** (`POST https://edge.joshsimpson.me/api/voice-note`)
   - Method: `POST`
   - Headers:
     - `Authorization`: `Bearer <EDGE_HUB_TOKEN>` (copy once from Windows Credential Manager `HermesSecrets/CLOUDFLARE_EDGE_HUB_TOKEN` or Secrets Store)
     - `Content-Type`: `application/json`
   - Request Body (`JSON`):
     - `audio_base64`: `<Base64 Encoded>`
     - `target`: `inbox` (or `paperclip`)
4. **Show Notification**
   - Add **Get Dictionary Value** for `structured.title` (or `id`) and show a confirmation notification (`Queued: <title>`).
