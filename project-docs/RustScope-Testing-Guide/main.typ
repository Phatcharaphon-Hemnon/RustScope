#set page(
  paper: "a4",
  margin: (x: 19mm, top: 18mm, bottom: 19mm),
  footer: [
    #line(length: 100%, stroke: 0.5pt + rgb("#c4d4d0"))
    #set text(size: 8.5pt, fill: rgb("#425652"))
    RustScope  /  Verification Testing Guide #h(1fr) Page #context counter(page).display()
  ],
)
#set document(title: "RustScope Verification Testing Guide")
#set text(font: "Sarabun", lang: "en", size: 10.5pt, top-edge: "ascender", bottom-edge: "descender")
#set par(leading: 0.45em, spacing: 0.65em)
#set block(spacing: 7pt)
#set heading(numbering: none)
#show link: set text(fill: rgb("#086456"))
#show link: underline
#show heading.where(level: 1): set text(size: 23pt, fill: rgb("#123f39"))
#show heading.where(level: 2): set text(size: 14pt, fill: rgb("#123f39"))
#show raw: set text(size: 9.5pt)

#let panel(body) = block(
  width: 100%, inset: (x: 11pt, y: 9pt), radius: 3pt,
  fill: rgb("#edf5f2"), body,
)
#set table(
  inset: (x: 8pt, y: 5pt),
  align: left + horizon,
  stroke: (x: none, y: 0.5pt + rgb("#c4d4d0")),
  fill: (_, y) => if y == 0 { rgb("#dceee8") },
)

= RustScope Verification Testing Guide

Test file-based ownership verification on an HTTPS website you control. You need access to publish files on the host and create a RustScope project.

== Set up a test website

+ Create a separate static test site with one `index.html` page and deploy it to an HTTPS host.
+ Create a RustScope project with the test site's URL as the *Target URL*. Copy the *File URL* and verification code shown in RustScope.
+ Create a plaintext file named `rustscope-verification.txt` containing only the verification code. Place it in the directory your host publishes. This example uses `public/`.

#panel[
  ```text
  rustscope-test-site/
  └── public/
      ├── index.html
      └── rustscope-verification.txt
  ```
]

== Deploy and verify

4. Redeploy the site. The example below uses a Target URL at the site root. If the URL includes a path such as `/demo/`, use the exact *File URL* shown by RustScope.
5. Open the *File URL* in a private browser window. Confirm that it returns `HTTP 200` and displays only the matching verification code without requiring login or redirecting.
6. Return to RustScope and select *Check verification*. The project should pass file verification.

#panel[
  *Target URL* \
  `https://demo.example.com/` \
  *File URL* \
  `https://demo.example.com/rustscope-verification.txt`
]

#pagebreak()

= Test cases and troubleshooting

Run the failure cases only on the dedicated test site. Restore the correct file after testing. Record the File URL, HTTP status, and RustScope result for each case.

#table(
  columns: (1.05fr, 1.4fr, 1.25fr),
  inset: (x: 8pt, y: 11pt),
  table.header([*Test case*], [*Expected result*], [*Observed result*]),
  [Verification file with the correct code], [HTTP 200. Verification passes.], [],
  [Verification file missing], [Verification fails.], [],
  [Verification file with an incorrect code], [HTTP 200. Verification fails.], [],
  [Correct file and code restored], [HTTP 200. Verification passes.], [],
)

== Troubleshoot verification failures

#table(
  columns: (1fr, 2.2fr),
  table.header([*Symptom*], [*What to check*]),
  [HTTP 404], [Check the filename and confirm it is in the published directory.],
  [HTTP 200 with an HTML page], [Check the host's fallback routing and confirm the file is in the right directory.],
  [The code appears but verification fails], [Confirm that the code belongs to the current project and that you opened the exact File URL shown in RustScope.],
)

#link("https://github.com/Phatcharaphon-Hemnon/RustScope/blob/eed384d37b03e82da0c775cffa60fe0d5d525d85/src/scope.rs#L157")[RustScope File URL implementation]
