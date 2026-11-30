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
 * [AccountActionPageRenderer] so the steps look and behave the same under every theme.
 *
 * When the resolve answer says `verificationRequired`, the page runs the verification before it offers
 * a password or passkey. The script below presents each step the `/api/account-actions/v1/verification`
 * doors describe: code entry, forms (with an authenticator app QR code and secret when the step enrols
 * one), a mailed link (the page polls), a redirect to an identity provider and back, a wallet request
 * shown as a link and a QR code (the page polls), and a choice between steps. It builds the DOM with
 * `textContent` only, so no server or user string is parsed as HTML; a QR code is the one server
 * value inserted as markup, parsed as an SVG document and imported as a node.
 *
 * The action token stays out of URLs. Before a redirect step the page keeps the token and the run in
 * `sessionStorage` (this tab only) so it can continue when the provider sends the person back; the
 * provider's parameters are removed from the address bar before they are posted. A mailed link opens
 * the page with only the link's own token (`?t=`), which is removed from the address bar and posted to
 * `/verification/link`; the tab where the activation started continues on its next poll.
 *
 * Renderers add [SECTION_HTML] next to their other states, [CSS] to their style block and [SCRIPT] in
 * a nonce-carrying script before their page script, which calls `window.AccountActionVerification`.
 */
object AccountActionVerificationPage {
    /** The verification state of the page; hidden until the page script shows it. */
    const val SECTION_HTML: String =
        """<section id="state-verification" hidden>
                  <h2 id="verification-heading">Confirm it is you</h2>
                  <div id="verification-body" aria-live="polite"></div>
                </section>"""

    /** Styles for the verification state. They use the page's own button and input styles otherwise. */
    val CSS: String =
        """
        #verification-heading{font-size:1.1rem;margin:0 0 0.75rem}
        .verify-field{display:block;margin:0.75rem 0}
        .verify-field input,.verify-field select{display:block;width:100%;box-sizing:border-box;padding:0.55rem 0.65rem;margin-top:0.35rem;font:inherit;border:1px solid var(--color-border, var(--border, #d7dbe4));border-radius:0.35rem;background:transparent;color:inherit}
        .verify-qr{display:flex;justify-content:center;margin:1rem 0}
        .verify-qr svg{width:220px;max-width:100%;height:auto}
        .verify-secret{font-family:ui-monospace,monospace;word-break:break-all;padding:0.5rem;border:1px dashed var(--color-border, var(--border, #d7dbe4));border-radius:0.35rem}
        .verify-error{color:var(--color-error, var(--error, #b3261e))}
        .verify-link{display:inline-block;margin:0.5rem 0;word-break:break-all}
        """.trimIndent()

    /**
     * `window.AccountActionVerification`: `pending()` (a redirect return, or null), `linkToken()` (the
     * `t` of a mailed link, or null), `run(options)` (runs the verification and resolves with the
     * satisfied run's id) and `confirmLink(container, linkToken)`. `options` takes `token`,
     * `container`, `returning` (from `pending()`) and an optional `text(key)` for translated copy.
     */
    val SCRIPT: String =
        """
        window.AccountActionVerification = (function () {
          var BASE = "/api/account-actions/v1/verification";
          var STORE = "account-action-verification";
          var COPY = {
            choose: "Choose how you want to confirm it is you.",
            emailSent: "We sent a link to your email address. Open it to continue. This page moves on by itself.",
            redirect: "You continue at the service that confirms who you are, and come back here afterwards.",
            redirectGo: "Continue",
            wallet: "Open your wallet to share the requested information. This page moves on by itself.",
            walletOpen: "Open your wallet",
            waiting: "Waiting for the verification to finish.",
            enrolScan: "Scan this code with your authenticator app, or enter the key below.",
            submit: "Continue",
            skip: "Skip this step",
            failed: "That did not go through. Try again.",
            ended: "The verification did not succeed.",
            restart: "Start again",
            linkConfirmed: "Your email address is confirmed. Go back to the page where you started to continue.",
            linkFailed: "This link cannot be used any more. Go back to the page where you started and try again.",
            checking: "Checking."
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

          function qr(svgText) {
            if (!svgText) return null;
            try {
              var doc = new DOMParser().parseFromString(svgText, "image/svg+xml");
              var svg = doc.documentElement;
              if (!svg || String(svg.nodeName).toLowerCase() !== "svg") return null;
              var scripts = svg.getElementsByTagName("script");
              if (scripts.length) return null;
              var wrap = node("div", "verify-qr");
              wrap.appendChild(document.importNode(svg, true));
              return wrap;
            } catch (e) { return null; }
          }

          function cleanUrl() {
            try { history.replaceState(null, "", location.pathname); } catch (e) {}
          }

          function readStore() {
            try { return JSON.parse(sessionStorage.getItem(STORE) || "null"); } catch (e) { return null; }
          }
          function writeStore(value) {
            try { sessionStorage.setItem(STORE, JSON.stringify(value)); } catch (e) {}
          }
          function dropStore() {
            try { sessionStorage.removeItem(STORE); } catch (e) {}
          }

          function linkToken() {
            if (location.hash && location.hash.length > 1) return null;
            var params = new URLSearchParams(location.search);
            return params.get("t");
          }

          function pending() {
            if (!location.search || location.search.length < 2) return null;
            var params = new URLSearchParams(location.search);
            if (params.get("t") && !params.get("state")) return null;
            var saved = readStore();
            if (!saved || !saved.token || !saved.verificationId || !saved.nodeId) return null;
            var data = {};
            params.forEach(function (value, key) { data[key] = value; });
            return { token: saved.token, verificationId: saved.verificationId, nodeId: saved.nodeId, callbackData: data };
          }

          function confirmLink(container, token) {
            cleanUrl();
            clear(container);
            container.appendChild(node("p", null, COPY.checking));
            return post("/link", { linkToken: token }).then(function (result) {
              clear(container);
              var ok = result.ok && result.body && result.body.confirmed === true;
              container.appendChild(node("p", ok ? null : "verify-error", ok ? COPY.linkConfirmed : COPY.linkFailed));
              return ok;
            }, function () {
              clear(container);
              container.appendChild(node("p", "verify-error", COPY.linkFailed));
              return false;
            });
          }

          function run(options) {
            var token = options.token;
            var box = options.container;
            var text = function (key) {
              var custom = options.text && options.text("verify." + key);
              return custom || COPY[key] || "";
            };
            var timer = null;
            var wallet = null;

            return new Promise(function (resolve) {
              function call(path, body) {
                body.token = token;
                return post(path, body).then(function (result) {
                  if (!result.ok || !result.body || !result.body.verification) throw new Error("refused");
                  return result.body.verification;
                });
              }

              function stop() { if (timer) { clearTimeout(timer); timer = null; } }

              function problem(view) {
                var p = node("p", "verify-error", text("failed"));
                box.appendChild(p);
                if (view) setTimeout(function () { if (p.parentNode) p.parentNode.removeChild(p); }, 6000);
              }

              function schedule(view, millis) {
                stop();
                timer = setTimeout(function () {
                  call("/poll", { verificationId: view.verificationId, nodeId: view.step.nodeId })
                    .then(handle, function () { schedule(view, millis); });
                }, Math.max(1000, millis || 3000));
              }

              function start() {
                stop();
                clear(box);
                box.appendChild(node("p", null, text("checking")));
                call("", {}).then(handle, function () { clear(box); ended(); });
              }

              function ended() {
                stop();
                dropStore();
                box.appendChild(node("p", "verify-error", text("ended")));
                var again = node("button", "secondary", text("restart"));
                again.type = "button";
                again.addEventListener("click", start);
                box.appendChild(again);
              }

              function renderChoices(view) {
                box.appendChild(node("p", null, text("choose")));
                view.choices.forEach(function (choice) {
                  var button = node("button", "secondary", choice.name || choice.nodeId);
                  button.type = "button";
                  button.addEventListener("click", function () {
                    button.disabled = true;
                    call("/choose", { verificationId: view.verificationId, nodeId: choice.nodeId })
                      .then(handle, function () { button.disabled = false; problem(view); });
                  });
                  box.appendChild(button);
                });
              }

              function renderForm(view) {
                var step = view.step;
                if (step.qrSvg || step.secret) {
                  box.appendChild(node("p", null, text("enrolScan")));
                  var code = qr(step.qrSvg);
                  if (code) box.appendChild(code);
                  if (step.secret) box.appendChild(node("p", "verify-secret", step.secret));
                }
                var form = node("form");
                var inputs = {};
                (step.fields || []).forEach(function (field) {
                  var label = node("label", "verify-field");
                  label.appendChild(node("span", null, field.label));
                  var input;
                  if (field.type === "select") {
                    input = node("select");
                    (field.options || []).forEach(function (option) {
                      var opt = node("option", null, option.label);
                      opt.value = option.value;
                      input.appendChild(opt);
                    });
                  } else {
                    input = node("input");
                    input.type = field.type === "password" ? "password" : "text";
                    if (field.type === "code") {
                      input.inputMode = "numeric";
                      input.autocomplete = "one-time-code";
                    }
                  }
                  input.name = field.id;
                  input.required = field.required === true;
                  inputs[field.id] = input;
                  label.appendChild(input);
                  form.appendChild(label);
                });
                var submit = node("button", "primary", step.submitLabel || text("submit"));
                submit.type = "submit";
                form.appendChild(submit);
                form.addEventListener("submit", function (event) {
                  event.preventDefault();
                  var values = {};
                  for (var id in inputs) values[id] = inputs[id].value;
                  submit.disabled = true;
                  call("/submit", { verificationId: view.verificationId, nodeId: step.nodeId, input: values })
                    .then(handle, function () { submit.disabled = false; problem(view); });
                });
                box.appendChild(form);
                var first = form.querySelector("input,select");
                if (first) first.focus();
              }

              function renderSkip(view) {
                if (!view.step.skipNodeId) return;
                var skip = node("button", "secondary", text("skip"));
                skip.type = "button";
                skip.addEventListener("click", function () {
                  skip.disabled = true;
                  call("/submit", { verificationId: view.verificationId, nodeId: view.step.skipNodeId, skip: true })
                    .then(handle, function () { skip.disabled = false; problem(view); });
                });
                box.appendChild(skip);
              }

              function renderWallet(view, step) {
                box.appendChild(node("p", null, text("wallet")));
                var code = qr(step.qrSvg);
                if (code) box.appendChild(code);
                if (step.url) {
                  var link = node("a", "verify-link", text("walletOpen"));
                  link.href = step.url;
                  link.rel = "noopener noreferrer";
                  box.appendChild(link);
                }
              }

              function renderRedirect(view) {
                var step = view.step;
                box.appendChild(node("p", null, text("redirect")));
                var go = node("button", "primary", text("redirectGo"));
                go.type = "button";
                go.addEventListener("click", function () {
                  if (!/^https?:\/\//i.test(step.url || "")) { problem(view); return; }
                  writeStore({ token: token, verificationId: view.verificationId, nodeId: step.nodeId });
                  location.assign(step.url);
                });
                box.appendChild(go);
              }

              function handle(view) {
                stop();
                clear(box);
                if (view.state === "completed" && view.satisfied === true) {
                  dropStore();
                  resolve(view.verificationId);
                  return;
                }
                if (view.state !== "in_progress") { ended(); return; }
                if (view.choices && view.choices.length) { renderChoices(view); return; }
                var step = view.step;
                if (!step) {
                  box.appendChild(node("p", null, text("waiting")));
                  return;
                }
                if (step.name) box.appendChild(node("p", null, step.name));
                if (step.kind === "code_entry" || step.kind === "form") {
                  renderForm(view);
                } else if (step.kind === "email_link") {
                  box.appendChild(node("p", null, text("emailSent")));
                  schedule(view, step.pollAfterMillis);
                } else if (step.kind === "redirect") {
                  renderRedirect(view);
                } else if (step.kind === "wallet") {
                  wallet = step;
                  renderWallet(view, step);
                  schedule(view, step.pollAfterMillis);
                } else {
                  if (wallet && wallet.nodeId === step.nodeId) renderWallet(view, wallet);
                  else box.appendChild(node("p", null, text("waiting")));
                  schedule(view, step.pollAfterMillis);
                }
                renderSkip(view);
              }

              var returning = options.returning;
              if (returning && returning.token === token) {
                cleanUrl();
                dropStore();
                clear(box);
                box.appendChild(node("p", null, text("checking")));
                call("/callback", {
                  verificationId: returning.verificationId,
                  nodeId: returning.nodeId,
                  callbackData: returning.callbackData
                }).then(handle, function () { clear(box); ended(); });
              } else {
                start();
              }
            });
          }

          return { pending: pending, linkToken: linkToken, run: run, confirmLink: confirmLink };
        })();
        """.trimIndent()
}
