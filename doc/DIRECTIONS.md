# Portfolio Project Directions

Welcome to the portfolio project directions. Historically, this assignment
was completed in parts. But due to the excessive grading load that the
assignment created, the portfolio project was converted to a single submission.
The individual steps were maintained in this repo for your reference, but the
assignment must be completed as outlined in this document. In other words,
**ignore** any submission instructions you see in the individual docs.

## Assignment Description

In this assignment, you are tasked with creating a software component from
scratch using OSU's discipline as follows:

- Create the kernel and enhanced interfaces as described in the
   [component interfaces docs](03-component-interfaces/03-component-interfaces.md)
- Create the secondary abstract class as described in the
   [component abstract class docs](04-component-abstract-class/04-component-abstract-class.md)
- Create one kernel implementation as described in the
   [component kernel implementation docs](05-component-kernel-implementation/05-component-kernel-implementation.md)

In addition, you must complete the following tasks:

- Write a systematic test suite for all methods in each interface as well as the
  common methods as described in the
  [finishing touches doc](06-component-finishing-touches/06-component-finishing-touches.md)
- Write two qualitatively different use cases for your component as described in the
  [finishing touches doc](06-component-finishing-touches/06-component-finishing-touches.md)

Finally, you may take your component above and beyond expectations by
completing the following tasks:

- Create a CI pipeline that automates your testing on GitHub
- Generate documentation for you component using JavaDoc
- Version your component using your preferred versioning style

## Assignment Rubric

The assignment is graded broadly on the following categories. See Carmen for
the official rubric:

- **Discipline** (30%): how well does the component follow the discipline?
- **Testing** (25%): how systematic are the test cases?
- **Best Practices** (20%): how well-written is the code?
- **Use Cases** (15%): how well do the use cases show off the component?
- **Reflection** (10%): how thoughtful is the writing?

## Assignment Instructions

To complete the assignment, you must do the following **in order**:

1. Review this entire document from top-to-bottom
   - Make sure you have read the rubric and know how you're being assessed
2. Use this repo as a template, as described in the main [README](../README.md)
3. Clone this repo to your machine
4. Create a new branch from `main` and complete all of your work on it
   - `main` must only contain the template files at the time of submission
   - The new branch may be called whatever you like, but `portfolio-project` is
     fine
5. Create your component on your new branch
   - Commit early and often
   - Use descriptive commit messages (e.g., "Add enhanced interfaces")
6. Test your component and include two use cases showing it off
7. Complete the reflection in the next section
8. Create a pull request from your branch to `main`
9. Submit a link of the pull request to Carmen

## Assignment Reflection

Following the completion of the portfolio project, please take some time to
fill out the following reflection prompts. There is no word count, but at least
a few sentences per question would be ideal.

> A common gripe that students express is how much they feel the work they do
> in class fails to map to the real world. Now that you've had a chance to
> complete the portfolio project, how much better (or worse) do you think you
> understand software development and why?

I have developed a much better understanding of software development because this project required me to design and implement a component from scratch rather than complete methods that had already been structured for me. I had to determine how a firewall rule set should operate, identify the necessary kernel methods, decide which functionality belonged in the secondary layer, and establish how network packets should be evaluated. This helped me understand the importance of planning and designing software before beginning its implementation.

One of the most valuable realizations was understanding how abstraction and modularity contribute to maintainable software. Since the enhanced methods relied only on the addRule, removeRule, and size methods, the packet evaluation and shadowed-rule detection functionality could operate independently of the underlying kernel implementation. Seeing these concepts work together in a functional project helped me understand their practical significance.

As a computer engineering student interested in cybersecurity, I also appreciated the opportunity to connect classroom concepts to real-world security applications. Implementing a firewall rule engine allowed me to better understand how software development principles can be applied to network security, access control, and vulnerability prevention.

> Also, did the portfolio project surface any gaps in your own knowledge of
> software development. If so, what are those gaps and how did you address them?

Yes, this project revealed several areas where I needed to improve. One of the biggest was my understanding of networking at the bit level. Although I was familiar with IP addresses and subnets, I had limited experience using bitwise operations and subnet masks to determine whether an IP address belonged to a particular CIDR block. Working with Java's signed integers introduced additional challenges that required careful implementation and testing.

I also realized that I needed more experience developing comprehensive test cases without an existing reference implementation. This required me to consider both the expected return values and the resulting state of the component. Additionally, I strengthened my understanding of Git workflows, including managing branches, organizing commits, and working with pull requests.

The IPv4 masking logic was particularly challenging because it required an understanding of both networking fundamentals and binary representations. Breaking the process down into individual operations and examining how different IP addresses interacted with subnet masks helped me understand the implementation. I addressed these gaps through independent research, debugging, testing, and reviewing the functionality of each component. This experience also reinforced the importance of being able to independently learn unfamiliar technical concepts, which is especially valuable in a constantly evolving field like cybersecurity.

> Finally, as a part of completing the portfolio project, to what extent has
> your perspective of software development changed, if at all? In other words,
> is software development something you still enjoy? If not, why not?

Completing this project has increased my appreciation and enjoyment of software development. Previously, I primarily viewed software development as writing code to solve a particular problem. However, I now better understand that effective software development also involves architectural decisions, managing complexity, anticipating potential vulnerabilities, and maintaining reliability.

One of the most important lessons I learned was that good software design does not necessarily require a complicated implementation. Limiting the kernel to three essential methods and making the Rule and Packet classes immutable helped reduce unnecessary complexity and prevent potential errors. I also developed a greater appreciation for software testing and its role in ensuring that a system behaves as intended under different circumstances.

What made this project particularly enjoyable was its connection to cybersecurity. My interests have increasingly shifted toward understanding how software systems can be exploited, how vulnerabilities can be identified, and how effective defensive mechanisms can be developed. This project demonstrated that software development is not separate from cybersecurity but is instead an essential part of building secure and reliable systems.

> One of the challenges of completing the portfolio project is picking up a lot
> of skills on your own. Some of these skills are, of course, software skills.
> However, there are plenty of other skills you may have picked up through
> this process. Therefore, the first question is what skills did you pick up
> through this process?

Throughout this project, I developed several technical and professional skills. From a software development perspective, I learned how to design a layered software component, establish clear method contracts, develop comprehensive JUnit test suites, and implement bitwise operations for IPv4 addressing and CIDR matching. I also gained experience configuring continuous integration through GitHub Actions and generating JavaDoc documentation.

From a cybersecurity perspective, I developed a stronger understanding of packet-filtering firewalls, network segmentation, default-deny policies, and the security implications of improperly ordered firewall rules. I learned how configuration mistakes can introduce vulnerabilities and how software can be developed to automatically identify potential security weaknesses.

Beyond technical skills, I improved my independent research, analytical thinking, problem-solving, time management, and project organization abilities. Unlike traditional assignments, this project required me to make independent decisions regarding its scope, architecture, functionality, and testing strategy. These responsibilities helped me become more comfortable approaching unfamiliar technical problems without relying on predefined solutions.

These skills are particularly relevant to my current vulnerability research work and my future interest in graduate-level cybersecurity research, where independently investigating problems and developing reliable solutions are essential.

> The follow-up question is: could you rephrase these skills you picked up
> as bullet points that you could put on a resume? Try it below.

-Designed and implemented a Java-based firewall rule engine utilizing first-match packet filtering, CIDR matching, protocol identification, port-range validation, and default-deny security policies.

-Developed automated shadowed-rule detection functionality to identify redundant and improperly ordered firewall rules that could compromise network security.

-Created a comprehensive 99-case JUnit test suite achieving full reachable line coverage to validate component functionality and reliability.

-Configured a GitHub Actions continuous integration pipeline to automate compilation, testing, code-style verification, and JavaDoc generation.

-Modeled network segmentation across LAN, DMZ, and database zones using zone-specific security policies and blocked-traffic logging.

-Applied object-oriented programming, abstraction, immutability, and layered software architecture to improve software maintainability, extensibility, and reliability.



> Next, how has working on this project affected your career trajectory?
> In other words, do you now hate the topic you picked? Or, are you even more
> interested in it? Both outcomes are valuable to your personal development.

Working on this project has strengthened my interest in cybersecurity and reinforced my decision to pursue a career in the field. Throughout my undergraduate studies in electrical and computer engineering, I have developed a growing interest in the intersection of software engineering, cybersecurity, and artificial intelligence. This project provided an opportunity to explore that intersection by developing software capable of identifying potential security weaknesses within firewall configurations.

My current work as a Vulnerability Researcher at Xtrinel has further contributed to my interest in automated vulnerability discovery, offensive security, adversarial testing, and the security of artificial intelligence systems. While much of my research involves identifying vulnerabilities and understanding how systems can be exploited, this project allowed me to explore the defensive side of cybersecurity by developing mechanisms that can identify configuration weaknesses before they become exploitable.

This experience also aligns with my plans to pursue a research-oriented Master of Science degree in Computer Science and Engineering at The Ohio State University, preferably through the thesis track. I am particularly interested in researching AI security, automated vulnerability discovery, and defensive mechanisms for emerging technologies.

Ultimately, this project reinforced my desire to pursue a career as a cybersecurity researcher and engineer who can contribute to both identifying security vulnerabilities and developing practical solutions to address them.

> Finally, consider the skills you've picked up and your current career
> trajectory. What are some things you could do to continue on your
> career trajectory? Also, who are some mentors you could contact to help
> you stay on your path?

Moving forward, I plan to continue developing my technical knowledge through independent projects, professional certifications, industry experience, and graduate education. I would like to expand this project by implementing stateful connection tracking, IPv6 support, and more advanced firewall rule analysis capable of detecting rules shadowed by combinations of preceding rules. I also intend to pursue the CompTIA Security+ certification and gain additional hands-on experience with network security technologies such as pfSense and iptables.

Beyond traditional cybersecurity, I want to continue exploring the security of artificial intelligence systems, particularly large language models, autonomous agents, automated vulnerability detection, and adversarial testing. My experience at Xtrinel provides an opportunity to further develop these interests through practical security research. Pursuing a thesis-based master's degree would also allow me to investigate these topics more extensively while strengthening my research methodology and technical expertise.

For academic mentorship, I would be interested in connecting with Professor Zhiqiang Lin and Professor Huan Sun at The Ohio State University. Professor Lin's research in systems and software security aligns with my interests in automated vulnerability discovery, while Professor Sun's research in artificial intelligence and language models aligns with my interest in AI security. I could also seek academic and professional guidance from Professor Steven Bibyk, whom I have previously had as an instructor within the Department of Electrical and Computer Engineering.

Additionally, I could seek mentorship from experienced cybersecurity researchers and colleagues at Xtrinel, participate in cybersecurity student organizations and capture-the-flag competitions, and utilize the resources available through Ohio State's Engineering Career Services. Building relationships with professionals and researchers who share similar interests would help me identify opportunities for growth and ultimately achieve my goal of contributing to the development of more secure and reliable technological systems.

## Assignment Advice

Broadly, this assignment may take anywhere from a few hours to over a full work
week (i.e., 40 hours) to complete depending on the complexity of your design.
Historically, the first part of this assignment was meant to help you scope down
your design, so it is still recommended to complete it even though it is not
graded. You may want to share your ideas with your instructor before you start
coding. In any case, it is your job to budget your time effectively.

With that said, it may not be a good idea to start early. Much of the
discipline will not be exposed to you until the end of week 3. Perhaps a good
starting time would be after your first midterm when you'll know if you need
an exam replacement.

In addition, you will have to learn some of the concepts (e.g., the common
methods) on your own, even though the course will cover them near the end of
the course. So, once you understand how to layer a component (i.e., after week
3), you can begin your work. Do not wait until the end of the course to start.

Also, you may submit the entire component **early** for a chance to get
feedback. There will be an early submission window, about a week before the
second midterm, where you can submit your completed component for an initial
grade. Any submissions after this point will not have a chance to resubmit.

Finally, if you have no idea where to start, consider checking out the
[part 1 docs](01-component-brainstorming/01-component-brainstorming.md).
There, you'll find a link to an article that includes project ideas. It is
recommended to follow the instructions in parts 1 through 6 anyway (even the
proof of concept for your own sanity), but you can continue to ignore the
individual submission instructions since you'll just be submitting everything at
once.

## Artificial Intelligence (AI) Policy

The purpose of this assignment is to help you develop your own skill and style
as a future software developer. You cannot do that if you shortcut your growth
by leveraging the available generative AI tools that exist today (e.g., ChatGPT,
Claude, Gemini, Codex, Copilot, etc.). In fact, even if you plan to entirely
write code in the future by burning tokens, you still need to fundamentally
understand software to step in when things go wrong. Therefore, use of these
tools on this assignment are strictly prohibited.

With that said, it is impossible to prevent you from using "AI" to develop
your component. Copilot is currently embedded in VS Code, and even disabling AI
integration in VS Code using the `chat.disableAIFeatures` is not enough. First,
it's very easy for you to flip the boolean to false or to delete the line
altogether, despite this being an obvious sign of ignoring this disclaimer in
your pull request. Second, there are probably hundreds of chat bot extensions
that bypass this setting. Third, there is really nothing stopping you from
using a third-party tool and dumping the resulting code here. Ultimately,
there is just no way to prove that you used AI.

However, in the same way that educators have no control over the usage of AI,
beyond coding with pen and paper, you have no control over the assessment
process. Therefore, it is in your best interest to do your own work because
only you can trust the work that you produce. If you do not develop the
expertise to do good work, you won't be able to evaluate the output of a chat
bot or agent. You will be putting your grade in the hands of an LLM. Use it at
your own risk.

With that said, since the type of student who will use "AI" on their component
is unlikely to even read this section, a series of prompts are provided in the
AGENTS.md file at the root of the repo. While the most desperate will
certainly find workarounds, hopefully it gives everyone else a good laugh.
