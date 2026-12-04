# Publish @ephemeral/stealth-receive 0.1.0

This box has no npm login (`npm whoami` fails). The package is packed and ready.

Tarball on the box:
`/workspace/ephemeral-stealth-sdk/ephemeral-stealth-receive-0.1.0.tgz`
(15.8 kB, name `@ephemeral/stealth-receive@0.1.0`, already built, tests 8/8 passed)

The npm search for `scope:ephemeral` returned 0 packages, so the `@ephemeral` organization may not exist yet. Creating it is a one-time step in the browser, then the publish command is one line.

On the Mac mini, logged in as `ephemeral_sirius`:

```bash
# 1) copy the tarball to the Mac if it is not already there, then:
npm whoami
# expect: ephemeral_sirius

# 2) if publish errors with a missing-scope / 403, first create the org
#    https://www.npmjs.com/org/create  (name: ephemeral), then retry:

npm publish ./ephemeral-stealth-receive-0.1.0.tgz --access public

# 3) confirm
npm view @ephemeral/stealth-receive version
# expect: 0.1.0
# live page: https://www.npmjs.com/package/@ephemeral/stealth-receive
```

Do not change the package name unless the org cannot be created. Only in that case, say so and we can republish unscoped as `ephemeral-stealth-receive`.
