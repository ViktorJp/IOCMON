Third-party code in IOCMON
==========================

iocmon.sh includes code written by others, under the licences below.

addonslhawk (in iocmon.sh): the SLH-DSA-SHA2-128s signature verifier, in awk, that IOCMON uses to check the
post-quantum signature (.sig2) of Kairos and Astraea releases on routers whose OpenSSL can't. It was taken from
Kairos 1.1.1 (https://codeberg.org/Synastry/Kairos), with its comment lines removed and its indentation changed.
The licence text below is the project's LICENSE file, as published at
https://codeberg.org/Synastry/Kairos/raw/branch/main/LICENSE (read December 6, 2026).

--------------------------------------------------------------------------------

MIT License

Copyright (c) 2026 Steve Mason (Synastry)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
