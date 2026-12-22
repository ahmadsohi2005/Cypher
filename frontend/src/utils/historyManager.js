import { supabase } from './supabaseClient';

export const HISTORY_PAGE_SIZE = 50;

export const getHistory = async (
    userId,
    { fromDate = '', toDate = '', offset = 0 } = {}
) => {
    if (!userId) return [];

    let query = supabase
        .from('user_history')
        .select('id, module, action, target, summary, created_at')
        .eq('user_id', userId)
        .order('created_at', { ascending: false })
        .range(offset, offset + HISTORY_PAGE_SIZE - 1);

    if (fromDate) {
        query = query.gte(
            'created_at',
            new Date(`${fromDate}T00:00:00`).toISOString()
        );
    }

    if (toDate) {
        const exclusiveEnd = new Date(`${toDate}T00:00:00`);
        exclusiveEnd.setDate(exclusiveEnd.getDate() + 1);
        query = query.lt('created_at', exclusiveEnd.toISOString());
    }

    const { data, error } = await query;

    if (error) {
        console.error('Error fetching history:', error);
        throw error;
    }

    return data || [];
};

export const saveActivity = async (activityData) => {
    if (!activityData) return;
    const { module, action, target, summary } = activityData;

    const { data: { session }, error: sessionError } = await supabase.auth.getSession();

    if (!session?.user?.id) {
        if (sessionError) console.error('Unable to read the current session:', sessionError);
        return;
    }

    const { error } = await supabase
        .from('user_history')
        .insert({
            user_id: session.user.id,
            module,
            action,
            target,
            summary
        });

    if (error) {
        console.error('Error saving history:', error.message, error.details);
    }
};

export const clearHistory = async (userId) => {
    if (!userId) return;

    const { error } = await supabase
        .from('user_history')
        .delete()
        .eq('user_id', userId);

    if (error) {
        console.error("Error clearing history:", error);
    }
};