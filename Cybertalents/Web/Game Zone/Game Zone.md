# Game Zone — Web Security Challenge Write-up

## Challenge Overview

- **Challenge:** Game Zone
- **Category:** Web Security
- **Difficulty:** Medium
- **Core vulnerabilities:** PHP insecure deserialization and command injection
- **Objective:** Identify the weakness in the profile mechanism and use it to demonstrate the impact of unsafe command execution.

> **Disclosure note:** The flag and the final challenge-specific answer are intentionally redacted. Replace neither placeholder with the real value if this write-up is intended to remain spoiler-free.

## 1. Initial Reconnaissance

When I opened the challenge website, I found a simple profile page displaying a user account. The page appeared to maintain the profile through a client-side cookie.

I inspected the HTTP request for `profile.php` using an intercepting proxy and found a cookie named `profile_info`. Its value was Base64-encoded.

I decoded the value:

```bash
printf '%s' 'BASE64_COOKIE_VALUE' | base64 -d
```

The decoded data had the structure of a PHP serialized object. It contained a `User` object with three properties:

- `username`
- `isAdmin`
- `active`

The serialized representation also showed PHP's visibility encoding for private properties. A private property name includes null-byte delimiters and the declaring class name. These bytes, as well as the string lengths in the serialized data, must be preserved exactly.

## 2. Understanding the Serialized Object

The original cookie represented a user whose administrative property was false. In PHP serialization, `b:0;` represents Boolean false, while `b:1;` represents Boolean true.

This suggested that the application was trusting object data supplied by the browser. If the server deserialized this cookie without validating its integrity, a user could potentially modify the object's properties.

I treated this as a hypothesis to test rather than assuming that changing the role alone would reveal the flag.

## 3. Testing the Privilege Property

I created a modified serialized object in which the user properties were changed to represent an administrator. I then Base64-encoded the object and supplied it as the `profile_info` cookie.

The page displayed the administrator profile after the modified cookie was submitted. This confirmed that the application accepted the altered object state.

However, this step did not reveal the flag. It demonstrated that the cookie could be tampered with and that the application trusted the deserialized properties.

## 4. Tracing the `active` Property

I then examined the `active` property. The original value looked like a timestamp.

A timestamp is normally processed as data. However, if an application inserts that value into a shell command without safe argument handling, shell metacharacters can change the meaning of the command.

For this challenge, the relevant test value used a command separator and `${IFS}` as a substitute for a space:

```text
;cat${IFS}/etc/passwd
```

`${IFS}` is expanded by a Unix shell to its field-separator whitespace. This can be useful in a controlled test when ordinary spaces are not accepted by the input path.

The serialized string length must match the exact byte length of the value. A wrong length can make the entire serialized object invalid.

## 5. Sending the Request

I automated the request with the companion `exploit.sh` script in this repository. The script:

1. Builds a serialized `User` object using the private property names.
2. Includes the controlled `active` value.
3. Base64-encodes the serialized object.
4. Sends it as the `profile_info` cookie.
5. Searches the HTTP response for a flag-shaped string.

Run it only against the authorized challenge instance:

```bash
chmod +x exploit.sh
./exploit.sh 'http://CHALLENGE-HOST'
```

The script expects the base URL and appends `/profile.php`. If the challenge uses a different path, update the request URL in the script.

## 6. Interpreting the Result

The response included output from the injected command in the profile page. This confirmed that user-controlled serialized data reached an unsafe command-execution path.

In the challenge, the relevant file output contained a specially formatted entry associated with the flag. The actual flag is deliberately omitted from this document:

```text
FLAG{[REDACTED]}
```

**Final answer:** `[REDACTED — intentionally hidden]`

## Technical Analysis

### A. Insecure deserialization

The application appears to deserialize data supplied by the client. PHP's `unserialize()` should not be used on untrusted input because an attacker may be able to construct objects with attacker-controlled property values.

A safer design is to keep session state on the server. If client-side data is necessary, use a narrowly defined data format such as JSON and validate every field. A signature can detect tampering, but it does not make unsafe deserialization safe.

### B. Trusting client-controlled authorization data

The application accepted a client-supplied administrative property. Authorization decisions should never depend on an unsigned role value stored in a browser cookie.

The server should derive the user's identity and permissions from trusted server-side session state and enforce authorization on every protected operation.

### C. Command injection

The `active` value appears to have reached a shell command. Concatenating untrusted data into a command string is dangerous because shell syntax can interpret parts of the input as control operators or additional commands.

The best defense is to avoid invoking a shell. Use native language functions for date and time handling. If a subprocess is genuinely required, pass arguments through an API that does not invoke a shell, and validate values against a strict expected format.

### D. The exploitation chain

The issue can be understood as a sequence:

1. **Untrusted cookie:** The application accepts serialized data from the browser.
2. **Object manipulation:** The serialized properties can be modified.
3. **Tainted value:** The `active` property is controlled by the requester.
4. **Unsafe command construction:** The value reaches a shell command without safe handling.
5. **Impact:** The application executes an unintended command and discloses file contents.

Fixing any of these trust boundaries can prevent this chain.

## Defensive Recommendations

- Do not call `unserialize()` on untrusted client input.
- Keep session and authorization state on the server.
- Never trust a client-supplied `isAdmin` or role property.
- Avoid shell commands when a native PHP function can perform the task.
- Do not concatenate user input into shell command strings.
- Validate timestamps using a strict format and reject unexpected characters.
- Return generic errors and avoid exposing command output to users.
- Add security tests for cookie tampering and command-injection payloads.

## Conclusion

This challenge demonstrates how two weaknesses can combine into a serious security issue. The editable cookie exposed insecure object deserialization, while unsafe use of the `active` property created a command-injection path. The important lesson is to treat all client-controlled data as untrusted and to keep authorization decisions and sensitive processing on the server.
