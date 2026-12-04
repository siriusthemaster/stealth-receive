# Publish @ephmoney/stealth-receive 0.2.0

This box has no npm login. The tarball is packed and tested (`npm pack`), the publish is done by Sirius on the Mac mini.

```bash
npm whoami            # expect: ephemeral_sirius
cd <folder with ephmoney-stealth-receive-0.2.0.tgz>
npm publish ./ephmoney-stealth-receive-0.2.0.tgz --access public
npm view @ephmoney/stealth-receive version   # expect: 0.2.0
```

0.1.0 is already on npm under the same name. 0.2.0 is a minor and adds only exports.
