import type { Session } from '@supabase/supabase-js';
import { type ReactNode, useCallback, useEffect, useMemo, useState } from 'react';
import { ApiError } from '../lib/api.ts';
import { fetchProfile, type Profile } from '../lib/data.ts';
import { supabase } from '../lib/supabase.ts';
import { AuthContext, type AuthContextValue, type AuthState } from './context.ts';

type ProfileState = { userId: string; profile: Profile | null; error: unknown };

export function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null | undefined>(undefined);
  const [profile, setProfile] = useState<ProfileState | null>(null);
  const [profileReloads, setProfileReloads] = useState(0);

  useEffect(() => {
    let active = true;
    void supabase.auth.getSession().then(({ data }) => {
      if (active) setSession(data.session);
    });
    const { data } = supabase.auth.onAuthStateChange((_event, next) => {
      setSession(next);
    });
    return () => {
      active = false;
      data.subscription.unsubscribe();
    };
  }, []);

  const userId = session?.user.id ?? null;
  useEffect(() => {
    if (!userId) return;
    let active = true;
    fetchProfile(userId).then(
      (p) => active && setProfile({ userId, profile: p, error: null }),
      (error: unknown) => active && setProfile({ userId, profile: null, error }),
    );
    return () => {
      active = false;
    };
  }, [userId, profileReloads]);

  const signIn = useCallback(async (email: string, password: string) => {
    const { error } = await supabase.auth.signInWithPassword({ email, password });
    if (error) {
      throw new ApiError(
        error.status ?? 400,
        error.code ?? 'sign_in_failed',
        error.code === 'invalid_credentials'
          ? "That email and password don't match an account."
          : error.message,
      );
    }
  }, []);

  const signOut = useCallback(async () => {
    await supabase.auth.signOut();
  }, []);

  const reloadProfile = useCallback(() => setProfileReloads((n) => n + 1), []);

  const state: AuthState = useMemo(() => {
    if (session === undefined) return { status: 'loading' };
    if (session === null) return { status: 'signed-out' };
    if (profile?.userId !== session.user.id) return { status: 'loading' };
    return {
      status: 'signed-in',
      session,
      profile: profile.profile,
      profileError: profile.error,
    };
  }, [session, profile]);

  const value: AuthContextValue = useMemo(
    () => ({ state, signIn, signOut, reloadProfile }),
    [state, signIn, signOut, reloadProfile],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
