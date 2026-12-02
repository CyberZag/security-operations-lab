# Incident response phases

I use NIST SP 800-61 as the skeleton: preparation, detection and analysis, containment, eradication, recovery, and lessons learned. The lab is small enough that I am every role. I still write the notes as if I have to hand them to someone else, because that is the skill.

In this lab, "the business" is me and a set of VMs I can revert. That changes eradication. Reverting a snapshot is acceptable here. It is not acceptable as the only plan for a machine I cannot rebuild. I say which situation I am in at the top of every case.

## Preparation

- Rules of engagement and the IP plan are current.
- Snapshots exist.
- Logs are flowing. A case without logs becomes a guessing exercise, and I would rather discover that before the case.
- The triage commands for Windows and Linux are in this folder, and I have run each of them once on a healthy VM so the first time is not during the case.
- The chain-of-custody template is blank and ready. I do not backfill it from memory an hour later if I can help it.

## Detection and analysis

- I write the question: what do I think happened, and what would show me I am wrong?
- I pull logs for a time window in UTC.
- I build a timeline from events I have, not from events that would make the story tidy.
- I rate confidence. "The rule fired" is not "the account is compromised."

## Containment

- Short term: stop the bleeding. Disconnect the virtual NIC, disable the lab account, take the web vhost offline.
- I snapshot before I disconnect if I need the disk state, and I snapshot after if I need a record of the contained state. I decide which one before I click.
- I do not power off a Windows VM if I still need memory. In this lab I usually do not need memory, and I say so. If I do, I use a documented acquisition tool and I follow that tool's manual. I do not improvise a dump procedure in the case notes.

## Eradication

- Remove the access path I actually found: the account, the task, the service, the file, the web shell's location if I found one.
- In the lab, reverting to `baseline-logged` is eradication if I have already copied the evidence off the VM.
- I do not "clean" a guest and call it done when I never learned how the change was made. I revert and I rebuild the lesson from the logs.

## Recovery

- Restore from the snapshot or from the package I installed.
- Rotate the lab credentials that were used on that VM.
- Watch the SIEM for the same indicator on the other lab hosts.
- Confirm the isolation check still passes.

## Lessons learned

The post-incident template is the place. I fill it even when the case was an exercise. An exercise that did not produce a lesson was a tour of the tools.

Playbooks: [phishing](phishing.md), [compromised account](compromised-account.md), [endpoint](endpoint-malware.md), [web server](web-server.md).
