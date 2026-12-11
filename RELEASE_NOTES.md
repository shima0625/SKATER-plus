# SKATER+ v0.2.1

> [!CAUTION]
> **This project is developed through "vibe coding": asking generative AI to generate and modify code. The code and documentation include AI-generated content.**

Changes from v0.2.0: fix unintended image-search redirects and add an independent Search redirect ON/OFF setting.

- Preserve image-search URLs such as `tbm=isch` and `udm=2`. Requests containing a `tbm` or `udm` search-mode parameter are left unchanged, preventing image, video, and news searches from being converted to regular text searches.
- Press A in the patcher to open settings, then X to toggle Search redirect. Use UP/DOWN to choose a GoogleFix setting and A to apply both settings.
- Choose any of the three GoogleFix settings independently of redirect ON/OFF. The main menu displays the installed settings, which are retained when reopening the settings screen.
- Use redirect ON for searches submitted from Google pages with cookies obtained through GoogleFix. Otherwise, choose OFF. Switching settings preserves cookies.

- Share the common WebKit delta across all six combinations to reduce download size.

After updating, reopen the patcher and press A to apply the browser patch with your chosen settings. Downloads include CIA, 3DSX, and `update.txt` for the patcher's built-in updater.
