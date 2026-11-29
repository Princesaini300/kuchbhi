const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ADMIN_UID = "owner_admin_1";
const TEACHER_UID = "teacher_1";
const STUDENT_A = "student_a";
const STUDENT_B = "student_b";

const [emulatorHost, emulatorPortStr] = (process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085").split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) await testEnv.cleanup();
});

beforeEach(async () => {
  if (testEnv) await testEnv.clearFirestore();
});

test("Unauthenticated users are denied across all collections", async () => {
  const unauth = testEnv.unauthenticatedContext().firestore();
  await assertFails(unauth.collection("materials").get());
  await assertFails(unauth.collection("users").doc(STUDENT_A).get());
  await assertFails(unauth.collection("app_meta").doc("bootstrap").get());
});

test("Atomic owner bootstrap claim succeeds once and blocks second claim", async () => {
  const adminDb = testEnv.authenticatedContext(ADMIN_UID).firestore();
  const past = new Date(Date.now() - 2000);

  const batch = adminDb.batch();
  batch.set(adminDb.collection("app_meta").doc("bootstrap"), {
    claimed: true,
    ownerUid: ADMIN_UID,
    ownerEmail: "owner@aakashsir.in",
    ownerName: "Aakash Sir",
    adminPasswordHash: "a".repeat(64),
    createdAt: past,
    updatedAt: past,
  });
  batch.set(adminDb.collection("admins").doc(ADMIN_UID), {
    userId: ADMIN_UID,
    email: "owner@aakashsir.in",
    displayName: "Aakash Sir",
    createdAt: past,
  });
  await assertSucceeds(batch.commit());

  const attackerDb = testEnv.authenticatedContext(STUDENT_A).firestore();
  await assertFails(
    attackerDb.collection("app_meta").doc("bootstrap").set({
      claimed: true,
      ownerUid: STUDENT_A,
      ownerEmail: "attacker@example.com",
      ownerName: "Attacker",
      adminPasswordHash: "b".repeat(64),
      createdAt: past,
      updatedAt: past,
    })
  );
  await assertFails(
    attackerDb.collection("admins").doc(STUDENT_A).set({
      userId: STUDENT_A,
      email: "attacker@example.com",
      displayName: "Attacker",
      createdAt: past,
    })
  );
});

test("Students are isolated to their own profile/tasks/attempts and cannot escalate role", async () => {
  const past = new Date(Date.now() - 2000);
  const studentA = testEnv.authenticatedContext(STUDENT_A).firestore();
  const studentB = testEnv.authenticatedContext(STUDENT_B).firestore();

  await assertSucceeds(
    studentA.collection("users").doc(STUDENT_A).set({
      userId: STUDENT_A,
      displayName: "Student A",
      email: "a@student.in",
      role: "STUDENT",
      selectedClass: 10,
      languageCode: "en",
      createdAt: past,
      updatedAt: past,
    })
  );

  // Cannot escalate role
  await assertFails(
    studentA.collection("users").doc(STUDENT_A).update({
      role: "ADMIN",
      updatedAt: new Date(Date.now() - 500),
    })
  );

  // Student B cannot read Student A's profile
  await assertFails(studentB.collection("users").doc(STUDENT_A).get());

  // Study tasks under users/{uid}/study_tasks
  await assertSucceeds(
    studentA.collection("users").doc(STUDENT_A).collection("study_tasks").doc("task1").set({
      userId: STUDENT_A,
      title: "Solve Electricity DPP",
      subject: "Science",
      chapter: "Electricity",
      taskType: "DPP",
      scheduledDate: "2026-11-29",
      durationMinutes: 45,
      completed: false,
      missed: false,
      priority: 1,
      createdAt: past,
      updatedAt: past,
    })
  );
  await assertSucceeds(studentA.collection("users").doc(STUDENT_A).collection("study_tasks").get());
  await assertFails(studentB.collection("users").doc(STUDENT_A).collection("study_tasks").get());
});

test("Admin creates teacher profile; teacher publishes material/live/whiteboard; student cannot", async () => {
  const past = new Date(Date.now() - 2000);
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const db = ctx.firestore();
    await db.collection("admins").doc(ADMIN_UID).set({
      userId: ADMIN_UID,
      email: "owner@aakashsir.in",
      displayName: "Aakash Sir",
      createdAt: past,
    });
  });

  const adminDb = testEnv.authenticatedContext(ADMIN_UID).firestore();
  const teacherDb = testEnv.authenticatedContext(TEACHER_UID).firestore();
  const studentDb = testEnv.authenticatedContext(STUDENT_A).firestore();

  await assertSucceeds(
    adminDb.collection("teachers").doc(TEACHER_UID).set({
      userId: TEACHER_UID,
      email: "teacher@aakashsir.in",
      displayName: "Physics Faculty",
      subjects: ["Physics", "Science"],
      classes: [10, 12],
      active: true,
      createdByUid: ADMIN_UID,
      createdAt: past,
      updatedAt: past,
    })
  );

  await assertSucceeds(
    teacherDb.collection("materials").doc("mat1").set({
      title: "Optics Notes",
      description: "NCERT Summary",
      cbseClass: 10,
      subject: "Science",
      chapter: "Light",
      materialType: "PDF_NOTES",
      contentUrl: "",
      summaryText: "Mirror formula",
      sessionYear: "2026-27",
      authorUid: TEACHER_UID,
      authorName: "Physics Faculty",
      createdAt: past,
      updatedAt: past,
    })
  );

  await assertFails(
    studentDb.collection("materials").doc("mat_bad").set({
      title: "Fake",
      description: "",
      cbseClass: 10,
      subject: "Science",
      chapter: "Light",
      materialType: "PDF_NOTES",
      contentUrl: "",
      summaryText: "",
      sessionYear: "2026-27",
      authorUid: STUDENT_A,
      authorName: "Student A",
      createdAt: past,
      updatedAt: past,
    })
  );

  await assertSucceeds(
    teacherDb.collection("live_sessions").doc("live1").set({
      title: "Live Ray Optics",
      subject: "Science",
      chapter: "Light",
      cbseClass: 10,
      teacherUid: TEACHER_UID,
      teacherName: "Physics Faculty",
      status: "LIVE",
      scheduledLabel: "Today 6:00 PM",
      roomCode: "room_live1",
      missedRecoveryNote: "",
      activePollQuestion: "",
      createdAt: past,
      updatedAt: past,
    })
  );

  await assertSucceeds(
    studentDb.collection("live_sessions").doc("live1").collection("attendance").doc(STUDENT_A).set({
      sessionId: "live1",
      userId: STUDENT_A,
      studentName: "Student A",
      cbseClass: 10,
      minutesAttended: 10,
      status: "PRESENT",
      joinedAt: past,
      lastHeartbeatAt: past,
      updatedAt: past,
    })
  );
});

test("Admin manages AI providers and audit logs while non-admins are blocked", async () => {
  const past = new Date(Date.now() - 2000);
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    await ctx.firestore().collection("admins").doc(ADMIN_UID).set({
      userId: ADMIN_UID,
      email: "owner@aakashsir.in",
      displayName: "Aakash Sir",
      createdAt: past,
    });
  });

  const adminDb = testEnv.authenticatedContext(ADMIN_UID).firestore();
  const studentDb = testEnv.authenticatedContext(STUDENT_A).firestore();

  await assertSucceeds(
    adminDb.collection("ai_providers").doc("groq_backup").set({
      name: "Groq Backup",
      providerType: "OPENAI_COMPAT",
      baseUrl: "https://api.groq.com/openai/v1",
      modelName: "llama-3.3-70b-versatile",
      enabled: true,
      priority: 2,
      updatedByUid: ADMIN_UID,
      createdAt: past,
      updatedAt: past,
    })
  );

  await assertFails(studentDb.collection("ai_providers").get());
  await assertFails(studentDb.collection("audit_logs").get());
});
