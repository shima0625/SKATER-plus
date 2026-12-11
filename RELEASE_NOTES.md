# SKATER+ v0.2.0

> [!CAUTION]
> **This project is developed through "vibe coding": asking generative AI to generate and modify code. The code and documentation include AI-generated content.**

Changes from v0.1.1: selectable GoogleFix settings, signed-out Google search handling, login compatibility, and a HOME-exit guard. Downloads are provided as CIA and 3DSX.

## GoogleFix settings

Press A in the patcher to choose a GoogleFix setting. Use UP/DOWN to select, then A to apply. The main menu shows the installed setting.

| Setting | Usage |
| --- | --- |
| Off | A switch-back option when search keeps working after using GoogleFix. |
| Accounts excluded | **Recommended.** Applies compatibility polyfills to Google pages while excluding accounts login domains. |
| Accounts included | Also applies polyfills to login pages. Login may be refused; wait for the page to finish loading and try again. After one successful login, switch to Accounts excluded or Off. |

Wait for login pages to finish loading before selecting an account. Switching settings preserves cookies. Clearing cookies may stop signed-out search from working. If this happens, enable GoogleFix and check search after signing in and out.

With no WebKit replacement, the menu shows `Off`. An unrecognized replacement shows `Unknown`. Either state allows you to select and apply a setting with A. Display detection reads only the first 128 bytes; installation verifies the complete input and generated files.

On a Japanese New Nintendo 3DS, Accounts excluded allowed login after page loading and signed-out search. Accounts included refused login three times before succeeding on the fourth attempt. After signing out and switching to Off, signed-out search continued to work.

## Search from Google pages

Search queries submitted from the Google home page are redirected to the browser search-box URL format. The query's encoded text is preserved.

The redirect applies to `/search` URLs containing `source=hp` and `q` on `google.com`, `google.co.jp`, `google.co.kr`, `google.co.uk`, `google.com.au`, `google.de`, `google.fr`, `google.ca`, `google.it`, `google.es`, `google.com.tw`, and `google.co.in`, with or without `www.`. The target is:

```text
https://www.google.co.jp/search?q=QUERY&ie=UTF-8&oe=UTF-8&hl=ja&client=safari
```

Removing `source=hp` prevents a redirect loop. Matching URLs are handled regardless of login status.

## Login user agent

With Request Mobile Sites enabled, the browser uses the ios7lite user agent:

```text
Mozilla/5.0 (iPhone; CPU iPhone OS 7_0 like Mac OS X) AppleWebKit/536.26 (KHTML, like Gecko) Version/6.0 Mobile/11A465 Safari/8536.25
```

Wait for the login page to finish loading before choosing a saved account. Selecting one during loading can cause a JavaScript error.

## HOME-exit guard

Browser shutdown skips the callback list when its pointer is null, allowing shutdown to continue when returning to HOME after visiting a site.

## Bounded TLS retries

Key-exchange calculation retries are limited to eight attempts. If failures continue, the connection ends instead of repeating the same calculation indefinitely.

## Updating

From v0.1.1, use the startup update prompt or SELECT in the main menu to update the patcher itself. Installing the new CIA over the existing one or replacing the 3DSX also works. Reopen the patcher, press A, and choose a GoogleFix setting to update the browser patch.

## Hardware checks

Google search, login after page loading, and returning to HOME were checked on a Japanese New Nintendo 3DS with this patch configuration.
