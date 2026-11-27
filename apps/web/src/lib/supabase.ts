import { createClient } from '@supabase/supabase-js';
import { ApiError } from './api.ts';
import { configProblem, SUPABASE_PUBLISHABLE_KEY, SUPABASE_URL } from './env.ts';

// With a configuration problem the app renders a setup screen instead, so the
// placeholder client is never used for requests.
export const supabase = createClient(
  configProblem ? 'http://127.0.0.1:1' : SUPABASE_URL,
  configProblem ? 'unconfigured' : SUPABASE_PUBLISHABLE_KEY,
  { auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: false } },
);

/** The signed-in user's current access token (refreshed by supabase-js as needed). */
export async function accessToken(): Promise<string> {
  const { data } = await supabase.auth.getSession();
  if (!data.session) {
    throw new ApiError(401, 'unauthorized', 'Your session has ended. Sign in again.');
  }
  return data.session.access_token;
}
