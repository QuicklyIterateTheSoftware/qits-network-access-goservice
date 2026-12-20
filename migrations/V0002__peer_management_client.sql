-- The peer management kind CLI is renamed CLIENT: a qits client keeps the config current itself
-- (the CLI's companion of `qits network-access up`, or the qits Android app).
alter table na_peer drop constraint na_peer_management_check;
update na_peer set management = 'CLIENT' where management = 'CLI';
alter table na_peer add constraint na_peer_management_check check (management in ('PLATFORM', 'CLIENT', 'MANUAL'));
