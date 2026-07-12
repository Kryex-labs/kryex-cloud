-- 002: coupons.redeemed_by must not block user deletion (GDPR erasure path):
-- keep the redemption record, null the user reference.
alter table kryex.coupons drop constraint if exists coupons_redeemed_by_fkey;
alter table kryex.coupons add constraint coupons_redeemed_by_fkey
    foreign key (redeemed_by) references kryex.profiles(user_id) on delete set null;
