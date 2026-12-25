# CSV fixtures for internal/importer

Hand written files in the shape of each supported export. No real
credentials.

- `bitwarden.csv`: the individual vault export header of Bitwarden
  (folder, favorite, type, name, notes, fields, reprompt, login_uri,
  login_username, login_password, login_totp). Contains a note and a card
  item that the importer skips.
- `generic.csv`: a hand made file with synonym headers, a blank row, a
  row with only a title and a comment, and a row with only a comment.
- `chrome.csv`: the Chrome password export header. Chrome is deferred to
  R2 as a named format; in R1 it is detected as generic and still maps.
- `semicolon.csv`: UTF-8 BOM, semicolon delimiter, a unix timestamp in a
  date column.
