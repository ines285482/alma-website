SET LOCAL lock_timeout='2s';
CREATE INDEX IF NOT EXISTS analytics_origin_profile_time ON public.analytics_events(profile_id,created_at) WHERE profile_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS analytics_origin_application_time ON public.analytics_events((metadata->>'application_id'),created_at) WHERE metadata->>'application_id' IS NOT NULL;
CREATE OR REPLACE FUNCTION public.admin_registration_origin(_application_id uuid, _user_id uuid, _created_at timestamp with time zone)
 RETURNS jsonb
 LANGUAGE sql
 STABLE
 SET search_path TO 'public'
AS $function$
 WITH candidates AS (
  SELECT e.created_at,
   CASE
    WHEN e.metadata->>'runtime'='web' THEN 'web'
    WHEN e.metadata->>'platform' IN ('web','ios','android') THEN e.metadata->>'platform'
    WHEN e.metadata->>'runtime'='native' THEN CASE
      WHEN e.user_agent ILIKE '%android%' THEN 'android'
      WHEN e.user_agent ~* 'iphone|ipad|ipod' THEN 'ios' ELSE 'unknown' END
    ELSE 'unknown'
   END AS platform,
   CASE WHEN e.event_type<>'pageview' AND e.metadata->>'application_id'=_application_id::text THEN 1
        WHEN e.event_type<>'pageview' THEN 2 ELSE 3 END AS priority
  FROM public.analytics_events e
  WHERE e.created_at BETWEEN _created_at-interval '30 minutes' AND _created_at+interval '30 minutes'
   AND e.event_type IN ('matching_started','join_completed','signup','sign_up','signup_completed','pageview')
   AND (e.event_type<>'pageview' OR e.created_at BETWEEN _created_at-interval '10 minutes' AND _created_at+interval '10 minutes')
   AND (e.user_id=_user_id OR e.profile_id=_application_id
    OR (_application_id IS NOT NULL AND e.metadata->>'application_id'=_application_id::text)
    OR e.profile_id=(SELECT mp.id FROM public.matching_profiles mp WHERE mp.application_id=_application_id))
   AND NOT public.admin_reporting_is_test(e.email)
   AND coalesce(e.path,'') !~ '^/(admin|design-audit)(/|$)'
   AND coalesce(e.referrer,'') !~* '^https?://(localhost|127[.]0[.]0[.]1)(:|/)'
   AND coalesce(e.metadata->>'environment','production') NOT IN ('development','test','qa','preview')
   AND coalesce(e.metadata->>'qa','false')<>'true'
   AND coalesce(e.user_agent,'') !~* '(bot|crawler|spider|headless|lighthouse)'
 ), measured AS (SELECT * FROM candidates WHERE platform<>'unknown'),
 best AS (SELECT * FROM measured WHERE priority=(SELECT min(priority) FROM measured))
 SELECT CASE WHEN count(DISTINCT platform)=1 THEN jsonb_build_object(
   'platform',min(platform),'evidence',CASE WHEN min(priority)<3 THEN 'registration_event' ELSE 'registration_session' END,
   'recorded_at',min(created_at))
  ELSE jsonb_build_object('platform','unknown','evidence','unknown','recorded_at',null) END
 FROM best;
$function$
;
CREATE OR REPLACE FUNCTION public.admin_acquisition_report_window(_start date, _end date, _country text DEFAULT 'all'::text, _platform text DEFAULT 'all'::text, _timezone text DEFAULT 'Europe/Lisbon'::text)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'public'
SET jit TO 'off'
AS $function$
DECLARE v_from timestamptz;v_to timestamptz;v_result jsonb;_days integer;
BEGIN
 IF auth.uid() IS NULL OR NOT public.has_role(auth.uid(),'admin') THEN RAISE EXCEPTION 'admin_required'; END IF;
 IF _start IS NULL OR _end IS NULL OR _country IS NULL OR _platform IS NULL OR _timezone IS NULL
 OR _timezone NOT IN ('Europe/Lisbon','Europe/Paris','UTC') OR _end<_start OR _end-_start>=366 OR _end>(now() AT TIME ZONE _timezone)::date
 OR _platform NOT IN ('all','web','ios','android','unknown') THEN RAISE EXCEPTION 'invalid_reporting_filter'; END IF;
 v_from:=_start::timestamp AT TIME ZONE _timezone;
 v_to:=(_end+1)::timestamp AT TIME ZONE _timezone;
 _days:=_end-_start+1;
 WITH
 profiles AS (
   SELECT ca.id,ca.user_id,ca.created_at,ca.country,ca.utm_source,ca.utm_medium,ca.utm_campaign,ca.referrer_url,ca.acquisition_source
   FROM public.club_applications ca WHERE NOT public.admin_reporting_is_test(ca.email)
   AND NOT EXISTS(SELECT 1 FROM public.user_roles r WHERE r.user_id=ca.user_id AND r.role='admin')
 ),
 earliest_profile AS (SELECT DISTINCT ON (user_id) * FROM profiles ORDER BY user_id,created_at,id),
 ev_base AS (
   SELECT e.id,e.created_at,e.session_id,e.event_type,e.path,e.metadata,e.utm_source,e.utm_medium,e.utm_campaign,e.referrer,coalesce(e.user_id,p.user_id,mp.user_id) AS resolved_user,
     CASE WHEN e.metadata->>'platform' IN ('ios','android','web') THEN e.metadata->>'platform'
       WHEN e.metadata->>'runtime'='native' THEN CASE WHEN e.user_agent ILIKE '%android%' THEN 'android' WHEN e.user_agent ~* 'iphone|ipad|ipod' THEN 'ios' ELSE 'unknown' END
       WHEN e.user_agent ~* 'capacitor|; wv[);]|iphone|ipad|ipod|android' THEN CASE WHEN e.user_agent ILIKE '%android%' THEN 'unknown' ELSE 'unknown' END
       ELSE 'web' END AS runtime_platform
   FROM public.analytics_events e LEFT JOIN profiles p ON p.id=e.profile_id
   LEFT JOIN public.matching_profiles mp ON mp.id=e.profile_id
   WHERE NOT public.admin_reporting_is_test(e.email)
   AND NOT EXISTS (SELECT 1 FROM auth.users au WHERE au.id=coalesce(e.user_id,p.user_id,mp.user_id) AND public.admin_reporting_is_test(au.email))
   AND coalesce(e.path,'') !~ '^/(admin|design-audit)(/|$)'
   AND coalesce(e.referrer,'') !~* '^https?://(localhost|127[.]0[.]0[.]1)(:|/)'
   AND coalesce(e.metadata->>'environment','production') NOT IN ('development','test','qa','preview')
   AND coalesce(e.metadata->>'qa','false') <> 'true'
   AND coalesce(e.user_agent,'') !~* '(bot|crawler|spider|headless|lighthouse)'
   AND NOT EXISTS(SELECT 1 FROM public.user_roles r WHERE r.user_id=coalesce(e.user_id,p.user_id,mp.user_id) AND r.role='admin')
 ),
 session_identity AS (SELECT session_id,min(resolved_user::text)::uuid AS user_id FROM ev_base WHERE resolved_user IS NOT NULL GROUP BY session_id HAVING count(DISTINCT resolved_user)=1),
 ev AS (
   SELECT e.*,coalesce(e.resolved_user::text,si.user_id::text,'session:'||e.session_id) AS actor
   FROM ev_base e LEFT JOIN session_identity si USING(session_id)
 ),
 first_touch AS (
   SELECT DISTINCT ON (actor) actor,
    coalesce(nullif(e.metadata->>'landing_path',''),nullif(split_part(e.path,'?',1),''),'Unattributed') AS landing,
    coalesce(nullif(e.metadata->>'campaign_id',''),nullif(e.utm_campaign,'')) AS campaign,
    nullif(e.metadata->>'ad_id','') AS ad,
    CASE WHEN e.utm_medium IN ('paid','cpc','ppc','paid_social') THEN CASE
      WHEN lower(e.utm_source) IN ('facebook','fb','instagram','ig','meta') THEN 'Meta Ads'
      WHEN lower(e.utm_source) IN ('google','gads','adwords','youtube') THEN 'Google Ads' ELSE 'Paid (unknown source)' END
    WHEN e.utm_source IN ('google','bing') OR e.referrer ~* '^https?://(www[.])?(google[.][^/]+|bing[.]com|duckduckgo[.]com)/' THEN 'SEO'
    WHEN e.utm_medium='email' THEN 'Email'
    WHEN e.referrer ~* '(instagram|facebook)' THEN 'Organic social'
    WHEN e.referrer ~* '(chatgpt|perplexity)' THEN 'AI / assistants'
    WHEN nullif(e.utm_source,'') IS NOT NULL THEN e.utm_source
    ELSE 'Unattributed / direct' END AS channel,
    e.runtime_platform
   FROM ev e WHERE e.event_type='pageview' AND e.created_at<v_to
   ORDER BY actor,e.created_at,e.id
 ),
 paid AS (
   SELECT am.user_id,min(am.initial_payment_at) AS first_paid,
    CASE max(am.billing_store) WHEN 'app_store' THEN 'ios' WHEN 'play' THEN 'android' WHEN 'stripe' THEN 'web' ELSE 'unknown' END AS billing_platform,
    bool_or(am.status IN ('active','active_forming','cancel_scheduled','pause_scheduled') AND
       ((am.status IN ('active','active_forming') AND coalesce(am.store_expires_at,am.subscription_current_period_end) IS NULL)
        OR coalesce(am.store_expires_at,am.subscription_current_period_end)>now())) AS active_paid
   FROM public.alma_memberships am JOIN auth.users u ON u.id=am.user_id
   WHERE am.initial_payment_at IS NOT NULL AND NOT public.admin_reporting_is_test(u.email)
   AND NOT EXISTS(SELECT 1 FROM public.user_roles r WHERE r.user_id=am.user_id AND r.role='admin')
   GROUP BY am.user_id
 ),
 facts AS (
   SELECT actor,runtime_platform AS platform,'sessions'::text AS kind,count(DISTINCT session_id)::bigint AS n
   FROM ev WHERE created_at>=v_from AND created_at<v_to GROUP BY actor,runtime_platform
   UNION ALL
   SELECT u.id::text,public.admin_registration_origin(pa.id,u.id,coalesce(pa.created_at,u.created_at))->>'platform','signups',1
   FROM auth.users u LEFT JOIN LATERAL(SELECT p.id,p.created_at FROM profiles p WHERE p.user_id=u.id ORDER BY p.created_at,p.id LIMIT 1) pa ON true
   WHERE u.created_at>=v_from AND u.created_at<v_to AND u.is_anonymous=false AND nullif(u.email,'') IS NOT NULL
     AND NOT public.admin_reporting_is_test(u.email) AND NOT EXISTS(SELECT 1 FROM public.user_roles r WHERE r.user_id=u.id AND r.role='admin')
   UNION ALL
   SELECT DISTINCT ON (coalesce(p.user_id::text,'application:'||p.id::text)) coalesce(p.user_id::text,'application:'||p.id::text),public.admin_registration_origin(p.id,p.user_id,p.created_at)->>'platform','questionnaires',1
   FROM profiles p LEFT JOIN first_touch ft ON ft.actor=p.user_id::text WHERE p.created_at>=v_from AND p.created_at<v_to
   UNION ALL
   SELECT p.user_id::text,p.billing_platform,'paid',1 FROM paid p LEFT JOIN first_touch ft ON ft.actor=p.user_id::text WHERE p.first_paid>=v_from AND p.first_paid<v_to
   UNION ALL
   SELECT actor,runtime_platform,'store_clicks',count(DISTINCT session_id)::bigint FROM ev WHERE created_at>=v_from AND created_at<v_to AND event_type='join_download_app_click' GROUP BY actor,runtime_platform
 ),
 scoped AS (
   SELECT f.*,coalesce(ft.landing,'Unattributed') AS landing,CASE
     WHEN ft.channel IS NOT NULL AND ft.channel NOT LIKE 'Unattributed%' THEN ft.channel
     -- When tracking is missing, use only a known source recorded on the
     -- earliest profile available by the reporting cut-off.
     WHEN pa.created_at<v_to THEN CASE pa.acquisition_source
       WHEN 'Meta ads' THEN 'Meta Ads' WHEN 'Google ads' THEN 'Google Ads'
       WHEN 'ChatGPT' THEN 'AI / assistants' WHEN 'GEO' THEN 'AI / assistants'
       ELSE CASE WHEN pa.acquisition_source IN ('Paid (unknown source)','TikTok ads',
        'Microsoft ads','OpenAI ads','Meta (unknown medium)','Instagram organic',
        'Facebook organic','Organic social','SEO','Email','Referral','Partner','App search','Direct')
        THEN pa.acquisition_source ELSE 'Unattributed' END
       END
     ELSE 'Unattributed' END AS channel,
     coalesce(ft.campaign,pa.utm_campaign) AS campaign,ft.ad
   FROM facts f LEFT JOIN first_touch ft USING(actor)
   LEFT JOIN earliest_profile pa ON pa.user_id::text=f.actor
   WHERE (_platform='all' OR f.platform=_platform) AND (_country='all' OR lower(pa.country)=lower(_country))
 ),
 -- One eligible conversion per actor. Both events must fall inside the
 -- report scope, in order. Never infer identity from a shared session.
 linked_visits AS (SELECT e.actor,min(e.created_at) AS first_visit FROM ev e JOIN session_identity si USING(session_id) WHERE si.user_id::text=e.actor AND e.event_type='pageview' AND e.created_at>=v_from AND (_platform='all' OR e.runtime_platform=_platform) GROUP BY e.actor),
 transitions AS (
   SELECT s.actor, u.created_at AS registered, a.submitted, p.first_paid,
     s.signup, s.form, s.member
   FROM (
     SELECT actor, bool_or(kind='signups') AS signup,
       bool_or(kind='questionnaires') AS form, bool_or(kind='paid') AS member
     FROM scoped WHERE kind IN ('signups','questionnaires','paid') GROUP BY actor
   ) s
   LEFT JOIN auth.users u ON u.id::text=s.actor
   LEFT JOIN LATERAL (
     SELECT min(pr.created_at) AS submitted FROM profiles pr
     WHERE pr.user_id::text=s.actor AND pr.created_at>=v_from AND pr.created_at<v_to
   ) a ON true
   LEFT JOIN paid p ON p.user_id::text=s.actor
 ),
 dimensions AS (
   SELECT 'channels' AS dimension,channel AS key,kind,n FROM scoped
   UNION ALL SELECT 'articles',landing,kind,n FROM scoped WHERE landing<>'Unattributed'
   UNION ALL SELECT 'campaigns',campaign,kind,n FROM scoped WHERE campaign IS NOT NULL
   UNION ALL SELECT 'ads',ad,kind,n FROM scoped WHERE ad IS NOT NULL
 ),
 external AS (
   SELECT provider,dimension_type,dimension_key,max(label) AS label,sum(clicks) AS clicks,sum(impressions) AS impressions,
    sum(spend_cents) FILTER(WHERE currency='EUR') AS spend_cents,sum(downloads) AS downloads,sum(reported_purchases) AS reported_purchases
   FROM public.admin_acquisition_daily daily JOIN public.admin_acquisition_sync sync USING(provider) WHERE daily.run_id=sync.current_run AND metric_date>=_start AND metric_date<=_end
    -- Provider-wide data cannot honestly be narrowed to Alma member platform/country filters.
    AND _country='all' AND _platform='all'
   GROUP BY provider,dimension_type,dimension_key
 ),
 all_dimensions AS (
   SELECT * FROM dimensions
   UNION ALL SELECT CASE dimension_type WHEN 'page' THEN 'articles' WHEN 'campaign' THEN 'campaigns' WHEN 'ad' THEN 'ads' END,dimension_key,'sessions',0 FROM external WHERE dimension_type IN ('page','campaign','ad')
 ),
 combined AS (
   SELECT d.dimension,d.key,coalesce(ex.label,d.key) AS label,
    coalesce(sum(d.n) FILTER(WHERE d.kind='sessions'),0) AS sessions,
    coalesce(sum(d.n) FILTER(WHERE d.kind='signups'),0) AS signups,
    coalesce(sum(d.n) FILTER(WHERE d.kind='questionnaires'),0) AS questionnaires,
    coalesce(sum(d.n) FILTER(WHERE d.kind='paid'),0) AS paid,
    ex.clicks,ex.impressions,ex.spend_cents,ex.downloads AS reported_installs,ex.reported_purchases
   FROM all_dimensions d LEFT JOIN external ex ON ex.dimension_key=d.key AND ex.provider=CASE d.dimension WHEN 'articles' THEN 'gsc' ELSE 'meta' END AND ex.dimension_type=CASE d.dimension WHEN 'articles' THEN 'page' WHEN 'campaigns' THEN 'campaign' WHEN 'ads' THEN 'ad' END
   GROUP BY d.dimension,d.key,ex.label,ex.clicks,ex.impressions,ex.spend_cents,ex.downloads,ex.reported_purchases
 )
 SELECT jsonb_build_object('generated_at',now(),'range',jsonb_build_object('from',v_from,'to',v_to,'days',_days,'start_date',_start,'end_date',_end,'timezone',_timezone),
  'linked', (SELECT jsonb_build_object(
    'signups',count(*) FILTER(WHERE t.signup AND EXISTS (
      SELECT 1 FROM ev e JOIN session_identity si USING(session_id)
      WHERE e.actor=t.actor AND si.user_id::text=t.actor AND e.event_type='pageview'
        AND e.created_at>=v_from AND e.created_at<=t.registered
        AND (_platform='all' OR e.runtime_platform=_platform)
    )),
    'questionnaires',count(*) FILTER(WHERE t.signup AND t.form AND t.submitted>=t.registered),
    'paid',count(*) FILTER(WHERE t.form AND t.member AND t.first_paid>=t.submitted)
  ) FROM transitions t LEFT JOIN linked_visits lv USING(actor)),
  'totals',jsonb_build_object('sessions',coalesce((SELECT sum(n) FROM scoped WHERE kind='sessions'),0),'signups',coalesce((SELECT sum(n) FROM scoped WHERE kind='signups'),0),
   'questionnaires',coalesce((SELECT sum(n) FROM scoped WHERE kind='questionnaires'),0),'paid',coalesce((SELECT sum(n) FROM scoped WHERE kind='paid'),0),
   'active_paid',(SELECT count(*) FROM paid p WHERE active_paid AND (_country='all' OR EXISTS(SELECT 1 FROM profiles a WHERE a.user_id=p.user_id AND lower(a.country)=lower(_country))) AND (_platform='all' OR p.billing_platform=_platform)),
   'store_clicks',coalesce((SELECT sum(n) FROM scoped WHERE kind='store_clicks'),0),'downloads',(SELECT sum(downloads) FROM external WHERE provider='stores' AND dimension_type='platform')),
  'revenue',public.admin_revenue_summary(v_from,v_to,_country,_platform),
  'platforms',(SELECT jsonb_agg(jsonb_build_object('key',p.platform,'signups',coalesce((SELECT sum(n) FROM scoped WHERE kind='signups' AND platform=p.platform),0),'questionnaires',coalesce((SELECT sum(n) FROM scoped WHERE kind='questionnaires' AND platform=p.platform),0)) ORDER BY p.rank)
    FROM (VALUES('web',1),('ios',2),('android',3),('unknown',4)) p(platform,rank) WHERE _platform='all' OR p.platform=_platform),
  'channels',coalesce((SELECT jsonb_agg((to_jsonb(c)-'dimension')||jsonb_build_object('signup_platforms',
    (SELECT jsonb_object_agg(p.platform,coalesce((SELECT sum(n) FROM scoped WHERE kind='signups' AND channel=c.key AND platform=p.platform),0)) FROM (VALUES('web'),('ios'),('android'),('unknown')) p(platform)))
    ORDER BY paid DESC,questionnaires DESC,sessions DESC) FROM combined c WHERE dimension='channels'),'[]'::jsonb),
  'articles',coalesce((SELECT jsonb_agg(to_jsonb(c)-'dimension' ORDER BY paid DESC,questionnaires DESC,sessions DESC) FROM combined c WHERE dimension='articles'),'[]'::jsonb),
  'campaigns',coalesce((SELECT jsonb_agg(to_jsonb(c)-'dimension' ORDER BY paid DESC,questionnaires DESC,sessions DESC) FROM combined c WHERE dimension='campaigns'),'[]'::jsonb),
  'ads',coalesce((SELECT jsonb_agg(to_jsonb(c)-'dimension' ORDER BY paid DESC,questionnaires DESC,sessions DESC) FROM combined c WHERE dimension='ads'),'[]'::jsonb),
  'coverage',jsonb_build_object('attributed_paid',coalesce((SELECT sum(n) FROM scoped WHERE kind='paid' AND channel NOT LIKE 'Unattributed%'),0),
   'unattributed_paid',coalesce((SELECT sum(n) FROM scoped WHERE kind='paid' AND channel LIKE 'Unattributed%'),0),
   'gsc',public.admin_acquisition_provider_status('gsc'),
   'meta',public.admin_acquisition_provider_status('meta'),
   'stores',public.admin_acquisition_provider_status('stores'))
 ) INTO v_result;
 RETURN v_result;
END;
$function$
;