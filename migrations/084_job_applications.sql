-- 084: job applications from kryexlabs.com/careers (app/careers.py).
--
-- The website's /api/careers-apply validates the form (honeypot, rate limits, PDF check) and, besides emailing
-- deepak@, stores the application here through POST /v1/careers/applications, authenticated with a key only the
-- website's server holds (CAREERS_INGEST_KEY). Kryex Labs staff (platform admins) read them in Kryex Admin >
-- Applicants. The resume (PDF, at most 2 MB) is kept with the application; an applicant can ask for deletion any time
-- and the row (resume included) is removed.

create table if not exists kryex.job_applications (
    id            uuid primary key default gen_random_uuid(),
    role          text not null,
    name          text not null,
    email         text not null,
    phone         text not null default '',
    college       text not null default '',
    year          text not null default '',
    linkedin      text not null default '',
    post_url      text not null default '',
    post_text     text not null default '',
    samples       text not null default '',
    why           text not null default '',
    resume        bytea,
    resume_name   text not null default '',
    location      text not null default '',
    status        text not null default 'new' check (status in ('new', 'shortlisted', 'interview', 'hired', 'rejected')),
    notes         text not null default '',
    score         integer check (score between 0 and 100),
    created_at    timestamptz not null default now(),
    updated_at    timestamptz not null default now(),
    updated_by    text not null default '',
    check (char_length(name) between 1 and 100),
    check (char_length(email) between 3 and 254),
    check (resume is null or octet_length(resume) <= 2 * 1024 * 1024)
);
create index if not exists job_applications_role_created_idx on kryex.job_applications (role, created_at desc);
create index if not exists job_applications_email_idx on kryex.job_applications (lower(email));
