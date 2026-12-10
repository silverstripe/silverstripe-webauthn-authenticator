/* global window */

import fallbacks from '../../lang/src/en.json';

/**
 * Translate a text of this module. Some texts have a variant for passkeys ("<key>_PASSKEY"), used
 * when the site also allows authenticators other than security keys.
 *
 * @param {string} key
 * @param {boolean} passkeys
 * @returns {string}
 */
export default (key, passkeys = false) => {
  const passkeyKey = `${key}_PASSKEY`;
  const textKey = passkeys && fallbacks[passkeyKey] ? passkeyKey : key;
  return window.ss.i18n._t(textKey, fallbacks[textKey]);
};
