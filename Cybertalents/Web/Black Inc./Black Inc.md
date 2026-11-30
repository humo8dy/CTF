# Black Inc. — CyberTalents Web Security Write-up

**Category:** Web Security  
**Difficulty:** Medium  
**Challenge:** Black Inc.

## Challenge Overview

Black Inc. is a file-sharing web application. The challenge description hints that file uploading has been disabled by the administrator. The goal is to investigate how that restriction is enforced and determine whether the upload functionality can still be reached through a direct HTTP request.

> **Spoiler warning:** This write-up documents the solution path. The flag and final answer are intentionally omitted.

## 1. Initial Reconnaissance

I opened the challenge website and reviewed the main page, its visible functionality, and the available navigation links.

The site displayed a message indicating that uploading was disabled:

```text
Sorry, File uploading has been disabled by the administrator!
```

This message suggested that the upload feature was restricted. However, a message displayed by the front end does not necessarily prove that the server rejects upload requests.

## 2. Inspect the Page and Source

I checked the page source and browser developer tools for:

- HTML comments or hidden elements.
- JavaScript responsible for displaying or enforcing the upload restriction.
- The upload form's action URL and field names.
- Requests made while loading or navigating the website.

I did not find anything useful in the basic page source, so I continued exploring the site.

## 3. Inspect the Login Page

I visited the login page and inspected its source code and form behavior. No obvious clue was found during this initial inspection.

A login page is worth examining during web challenges, but I did not need to bypass authentication to solve this challenge.

## 4. Understand the Upload Restriction

The key observation was that the website showed a disabled-upload message on the page, but this alone did not establish whether the upload endpoint enforced the restriction server-side.

I therefore tested whether the server would accept a direct multipart/form-data request rather than relying on the website's visible upload interface.

## 5. Prepare a Test Upload

I created a small HTML file named `upload.html` as a harmless test file. This was used to check whether the server accepted a file-upload request.

The test file was not intended to execute server-side code.

## 6. Send a Direct Upload Request

I used `curl` to submit the file directly to the site's root endpoint. In the authorized challenge environment, the request was:

```bash
curl -F "file=@upload.html" "http://<CHALLENGE_HOST>/"
```

Replace `<CHALLENGE_HOST>` with the hostname assigned to the active CyberTalents challenge instance.

### Command breakdown

- `curl`: sends an HTTP request from the command line.
- `-F`: submits a multipart/form-data field.
- `file=@upload.html`: attaches the local file using the form field named `file`.
- `http://<CHALLENGE_HOST>/`: the target endpoint used in the test.

This request bypassed the disabled upload interface by interacting directly with the endpoint instead of relying on the front-end controls.

## 7. Analyze the Response

The server responded with a success message and revealed the challenge flag.

The result demonstrated that the upload restriction presented by the website was not effectively enforced for this direct request.

**Flag:** `REDACTED`

## 8. Root Cause

The issue was a discrepancy between the user interface and the server-side handling of the upload request.

The front end displayed a disabled-upload message, but the server still accepted a direct upload request. A security restriction should not rely solely on hiding or disabling a feature in the browser.

## 9. Security Recommendations

To prevent this type of issue:

- Enforce authorization and upload restrictions on the server for every request.
- Do not rely on hidden HTML elements, JavaScript, or interface messages as security controls.
- Validate uploaded files using allow-listed extensions, content checks, and appropriate size limits.
- Store uploaded files outside executable web directories when possible.
- Use safe filenames and avoid trusting client-supplied MIME types.
- Log and monitor upload attempts.

## 10. Conclusion

The challenge was solved by inspecting the application, recognizing that the visible upload restriction might not be enforced at the server, and testing the upload endpoint directly with a multipart request.

The important lesson is to verify security controls at the server-side request boundary rather than assuming a front-end restriction is effective.

---

*This write-up is intended for the authorized CyberTalents challenge environment.*
