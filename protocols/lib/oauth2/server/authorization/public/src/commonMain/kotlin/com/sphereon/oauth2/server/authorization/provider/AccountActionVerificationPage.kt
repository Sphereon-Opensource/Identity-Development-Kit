/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.sphereon.oauth2.server.authorization.provider

/**
 * The identity verification part of the account-action page, shared by every
 * [AccountActionPageRenderer] so it behaves the same under every theme.
 *
 * When the resolve answer says `verificationRequired`, the page runs the verification before it offers a
 * password or passkey. The person verifies on separate verification pages: the script asks
 * `/api/account-actions/v1/verification` where to go, keeps the action token in `sessionStorage` (this tab
 * only), and sends the browser there. The verification pages come back to this page with a one-time result
 * in the query parameter `idv_result`; the script removes it from the address bar and posts it with the
 * token to `/verification/result`, which answers whether the run is satisfied, names it for completion and
 * lists the credentials the run set. A run that set the account's credentials completes the action at once:
 * the page shows no credential page of its own. The action token stays out of URLs.
 *
 * Renderers add [SECTION_HTML] next to their other states, [CSS] to their style block and [SCRIPT] in a
 * nonce-carrying script before their page script, which calls `window.AccountActionVerification`.
 */
object AccountActionVerificationPage {
    /** The verification state of the page; hidden until the page script shows it. */
    const val SECTION_HTML: String =
        """<section id="state-verification" hidden>
                  <h2 id="verification-heading">Confirm it is you</h2>
                  <div id="verification-body" aria-live="polite"></div>
                </section>"""

    /** Styles for the verification state. They use the page's own button styles otherwise. */
    val CSS: String =
        """
        #verification-heading{font-size:1.1rem;margin:0 0 0.75rem}
        .verify-error{color:var(--color-error, var(--error, #b3261e))}
        """.trimIndent()

    /**
     * `window.AccountActionVerification`: `pending()` (a return from the verification pages, or null) and
     * `run(options)`, which sends the person to the verification pages, or on a return redeems the result
     * and resolves with `{verificationId, credentials}`: the satisfied run's id and the credentials its own
     * steps set for the account (`passkey`, `password`, `pin`). When `credentials` is not empty the page
     * completes the action with the run alone and shows no password or passkey page. `options` takes
     * `token`, `container`, `returning` (from `pending()`) and an optional `text(key)` for translated copy.
     */
    val SCRIPT: String =
        """
        window.AccountActionVerification = (function () {
          var BASE = "/api/account-actions/v1/verification";
          var STORE = "account-action-verification";
          var PARAM = "idv_result";
          var COPY = {
            going: "You continue on the page that confirms who you are, and come back here afterwards.",
            checking: "Checking.",
            failed: "That did not go through. Try again.",
            ended: "The verification did not succeed.",
            restart: "Start again"
          };

          function post(path, body) {
            return fetch(BASE + path, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify(body)
            }).then(function (res) {
              return res.json()
                .catch(function () { return {}; })
                .then(function (parsed) { return { ok: res.ok, body: parsed }; });
            });
          }

          function node(tag, className, text) {
            var el = document.createElement(tag);
            if (className) el.className = className;
            if (text) el.textContent = text;
            return el;
          }

          function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }

          function readStore() {
            try { return JSON.parse(sessionStorage.getItem(STORE) || "null"); } catch (e) { return null; }
          }

          function writeStore(value) {
            try { sessionStorage.setItem(STORE, JSON.stringify(value)); } catch (e) {}
          }

          function dropStore() {
            try { sessionStorage.removeItem(STORE); } catch (e) {}
          }

          function pending() {
            var result = null;
            try { result = new URLSearchParams(location.search).get(PARAM); } catch (e) { result = null; }
            if (!result) return null;
            try { history.replaceState(null, "", location.pathname); } catch (e) {}
            var stored = readStore();
            dropStore();
            if (!stored || !stored.token) return null;
            return { token: stored.token, result: result };
          }

          function run(options) {
            var token = options.token;
            var box = options.container;
            function text(key) { return (options.text && options.text(key)) || COPY[key]; }

            return new Promise(function (resolve) {
              function ended(message) {
                clear(box);
                box.appendChild(node("p", "verify-error", message || text("ended")));
                var again = node("button", "primary", text("restart"));
                again.type = "button";
                again.addEventListener("click", start);
                box.appendChild(again);
              }

              function start() {
                clear(box);
                box.appendChild(node("p", null, text("going")));
                post("", { token: token }).then(function (res) {
                  var uri = res.ok && res.body && res.body.verificationUri;
                  if (!uri || !(/^https?:\/\//i.test(uri) || uri.charAt(0) === "/")) { ended(text("failed")); return; }
                  writeStore({ token: token });
                  location.assign(uri);
                }, function () { ended(text("failed")); });
              }

              var returning = options.returning;
              if (returning && returning.token === token && returning.result) {
                clear(box);
                box.appendChild(node("p", null, text("checking")));
                post("/result", { token: token, result: returning.result }).then(function (res) {
                  var verification = res.ok && res.body && res.body.verification;
                  if (verification && verification.satisfied === true && verification.verificationId) {
                    resolve({
                      verificationId: verification.verificationId,
                      credentials: Array.isArray(verification.credentials) ? verification.credentials : []
                    });
                  } else {
                    ended();
                  }
                }, function () { ended(text("failed")); });
              } else {
                start();
              }
            });
          }

          return { pending: pending, run: run };
        })();
        """.trimIndent()
}
