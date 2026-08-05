-- Synthetic CTFd-like fixture for CTFd Insight tests.
-- All names and values are fictional. This file contains no real event data.

CREATE TABLE `challenges` (
  `id` int,
  `name` text,
  `description` text,
  `attribution` text,
  `connection_info` text,
  `next_id` int,
  `max_attempts` int,
  `value` int,
  `category` text,
  `type` text,
  `state` text,
  `requirements` text,
  `logic` text,
  `initial` int,
  `minimum` int,
  `decay` int,
  `function` text,
  `position` int
) ENGINE=InnoDB;

INSERT INTO `challenges` VALUES
(1,'Packet Starter','Inspect the supplied packet capture and identify the protocol.','Example Author',NULL,NULL,NULL,100,'Forensics','standard','visible',NULL,'any',NULL,NULL,NULL,NULL,1),
(2,'Dynamic Web','Connect to the service: https://challenge.example.invalid and recover your per-team token.','Example Author',NULL,NULL,NULL,500,'Web','dynamic','visible',NULL,'any',500,100,20,'logarithmic',2),
(3,'Expert Radio','Onsite RF challenge. Measure the signal and recover the message.','Example Author',NULL,NULL,NULL,750,'RF','standard','visible',NULL,'any',NULL,NULL,NULL,NULL,3),
(4,'Hidden Draft','Not visible.','Example Author',NULL,NULL,NULL,100,'Misc','standard','hidden',NULL,'any',NULL,NULL,NULL,NULL,4);

CREATE TABLE `teams` (
  `id` int,
  `oauth_id` text,
  `name` text,
  `email` text,
  `password` text,
  `secret` text,
  `website` text,
  `affiliation` text,
  `country` text,
  `bracket_id` int,
  `hidden` int,
  `banned` int,
  `captain_id` int,
  `created` text
) ENGINE=InnoDB;

INSERT INTO `teams` VALUES
(1,NULL,'Example Team Alpha','alpha@example.invalid','not-a-real-hash',NULL,NULL,NULL,NULL,NULL,0,0,1,'2027-01-01 09:00:00'),
(2,NULL,'Example Team Beta','beta@example.invalid','not-a-real-hash',NULL,NULL,NULL,NULL,NULL,0,0,2,'2027-01-01 09:05:00'),
(3,NULL,'Hidden Test Team','hidden@example.invalid','not-a-real-hash',NULL,NULL,NULL,NULL,NULL,1,0,3,'2027-01-01 09:10:00');

CREATE TABLE `users` (
  `id` int,
  `oauth_id` text,
  `name` text,
  `password` text,
  `email` text,
  `type` text,
  `secret` text,
  `website` text,
  `affiliation` text,
  `country` text,
  `bracket_id` int,
  `hidden` int,
  `banned` int,
  `verified` int,
  `team_id` int,
  `created` text
) ENGINE=InnoDB;

INSERT INTO `users` VALUES
(1,NULL,'user-alpha','not-a-real-hash','user-alpha@example.invalid','user',NULL,NULL,NULL,NULL,NULL,0,0,1,1,'2027-01-01 09:00:00'),
(2,NULL,'user-beta','not-a-real-hash','user-beta@example.invalid','user',NULL,NULL,NULL,NULL,NULL,0,0,1,2,'2027-01-01 09:05:00'),
(3,NULL,'hidden-user','not-a-real-hash','hidden@example.invalid','user',NULL,NULL,NULL,NULL,NULL,1,0,1,3,'2027-01-01 09:10:00');

CREATE TABLE `submissions` (
  `id` int,
  `challenge_id` int,
  `user_id` int,
  `team_id` int,
  `ip` text,
  `provided` text,
  `type` text,
  `date` text
) ENGINE=InnoDB;

INSERT INTO `submissions` VALUES
(1,1,1,1,'192.0.2.10','SYNTHETIC{wrong}','incorrect','2027-01-01 10:00:00'),
(2,1,1,1,'192.0.2.10','SYNTHETIC{packet}','correct','2027-01-01 10:02:00'),
(3,1,2,NULL,'192.0.2.11','SYNTHETIC{packet}','correct','2027-01-01 10:03:00'),
(4,2,1,1,'192.0.2.10','SYNTHETIC{bad}','incorrect','2027-01-01 10:10:00'),
(5,2,1,1,'192.0.2.10','SYNTHETIC{retry}','ratelimited','2027-01-01 10:10:01'),
(6,2,1,1,'192.0.2.10','SYNTHETIC{dynamic}','correct','2027-01-01 10:15:00'),
(7,3,2,2,'192.0.2.11','SYNTHETIC{partial}','partial','2027-01-01 10:20:00');

CREATE TABLE `hints` (
  `id` int,
  `challenge_id` int,
  `type` text,
  `content` text,
  `cost` int,
  `requirements` text
) ENGINE=InnoDB;

INSERT INTO `hints` VALUES
(1,3,'standard','Synthetic hint text.',25,NULL);

CREATE TABLE `unlocks` (
  `id` int,
  `user_id` int,
  `team_id` int,
  `target` int,
  `date` text,
  `type` text,
  `cost` int
) ENGINE=InnoDB;

INSERT INTO `unlocks` VALUES
(1,2,2,1,'2027-01-01 10:19:00','hints',25);
