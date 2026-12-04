/**
 * The exchange adapters a grant file can name, by the name it writes under `adapter`.
 *
 * This is the only list of adapters. Add one by adding its file to this directory and its
 * entry here, and document its options in docs/use-cases/run-broker.md.
 */

import { oktaExchangeAdapter } from './okta';
import type { ExchangeAdapter } from './types';

export type { ExchangeAdapter } from './types';

export const EXCHANGE_ADAPTERS: ReadonlyMap<string, ExchangeAdapter> = new Map<string, ExchangeAdapter>([
  ['okta', oktaExchangeAdapter],
]);
