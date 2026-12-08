# Threat Map

I built this to show attack activity on a globe. It draws events from two places: made-up ones from a simulator, and real sessions recorded by a public honeypot dataset. These are the words I use for each side, and for the place where they meet.

## Language

**Event**:
One arc on the globe and one item in the feed. An event is either made up by the simulator or made from one real session.
_Avoid_: attack, hit, alert

**Session**:
One visit to a honeypot by one source, from first connection to close, as the public dataset recorded it. A session is real, and I only ever show an event made from it, never its raw text.
_Avoid_: connection, attacker, log

**Replay file**:
The file of events made from the sessions of one day, in the order they happened.
_Avoid_: dataset, replay data, feed file

## Two ways to name an event

**Attack type**:
One of the six categories the simulator makes events from: SSH brute force, Telnet botnet, RDP brute force, port scan, web exploit and malware dropper. Each has its own colour, port, service and technique. Only simulated events have a real attack type.
_Avoid_: threat type, category

**Session class**:
What a real session was doing. The classes are in a fixed order and the first one that fits wins: malware delivery, commands after login, port forwarding, credential guessing, scan or probe. A sixth class, other, is for a person or the model to use, never the rules. Only events made from sessions have a session class.
_Avoid_: attack type (that is the simulator's word), label, category

**Colour category**:
The attack type whose colour an event made from a session borrows, because the page has no colours of its own for session classes. It sets the colour and nothing else: it says nothing about what the session did.
_Avoid_: attack type (for an event made from a session)

**Verdict**:
One classifier's answer for one session: a session class, or "abstain" when the model declined or gave no usable answer. Abstain is a verdict and is not a class.
_Avoid_: prediction, result, label
