/**
 * What an exchange adapter gives the grant file loader.
 *
 * The core speaks RFC 8693 and nothing else. What one provider needs beyond the standard (how
 * its token endpoint is named) lives in that provider's adapter, and a grant file chooses the
 * adapter by name.
 */
export interface ExchangeAdapter {
  /**
   * The token endpoint URL for the options a grant file gives under `adapterOptions`.
   *
   * Throws on an option the adapter does not read, or a value it cannot use. The error text
   * names the option and never the vendor, because the loader puts it into its own error.
   * The loader checks the URL returned (https, no user name or password) as it checks a
   * `tokenEndpoint` written in the file.
   */
  tokenEndpoint(options: Readonly<Record<string, unknown>>): string;
}
