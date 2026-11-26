// These are explicit, fixed UI examples. They are NOT analysis rules.
// They cannot classify arbitrary user input and are never used as an API fallback.
const demoLimitations = [
  "هذه نتيجة توضيحية ثابتة لتجربة التصميم، وليست فحصًا فعليًا.",
  "مؤشرات الاشتباه لا تمثل دليلًا قاطعًا على الاحتيال، وغيابها لا يضمن السلامة."
];

export const SAMPLES = [
  {
    id: "high",
    input: {
      message_text: "تنبيه: سيتم تعليق حسابك خلال ساعة. لتجنب الإيقاف، أرسل رمز التحقق إلى الموظف فورًا عبر https://secure-update.example/account",
      url: null,
      source: "sms"
    },
    report: {
      request_id: "demo-sensitive-data",
      risk_level: "high",
      summary: "يجمع هذا المثال بين طلب رمز تحقق والتهديد بتعليق الحساب والضغط الزمني. اجتماع هذه المؤشرات يستدعي التوقف والتحقق المستقل.",
      indicators: [
        { category: "sensitive_data", evidence: "أرسل رمز التحقق إلى الموظف", source: "text", severity: "high", description: "طلب رمز التحقق عبر رسالة قد يعرّض إمكانية الدخول إلى حسابك للخطر." },
        { category: "urgency", evidence: "خلال ساعة", source: "text", severity: "medium", description: "مهلة قصيرة تضغط على المتلقي للتصرف قبل أن يتحقق." },
        { category: "threat", evidence: "سيتم تعليق حسابك", source: "text", severity: "medium", description: "التهديد بتعليق الحساب يعزز الضغط، ويُفسر مع بقية المؤشرات." }
      ],
      url_analysis: [
        { hostname: "secure-update.example", display_url: "https://secure-update.example/account", findings: ["النطاق هنا تجريبي مخصص للمثال.", "وجود HTTPS وحده لا يثبت موثوقية الجهة أو الموقع."] }
      ],
      recommendations: ["لا تشارك رمز التحقق أو كلمة المرور مع المرسل.", "تحقق من حالة الحساب عبر التطبيق الرسمي الذي تعرفه.", "تواصل مع الجهة من خلال رقم رسمي مستقل عن الرسالة."],
      limitations: [...demoLimitations, "لم تتم زيارة الرابط أو التحقق من سمعة النطاق أو هوية المرسل."]
    }
  },
  {
    id: "medium",
    input: {
      message_text: "مطلوب موظفون للعمل عن بعد براتب مرتفع. احجز مكانك اليوم، وأرسل بياناتك الشخصية قبل أن نشرح تفاصيل الوظيفة.",
      url: null,
      source: "whatsapp"
    },
    report: {
      request_id: "demo-job-offer",
      risk_level: "medium",
      summary: "يتضمن المثال عرض وظيفة غامضًا مع طلب مبكر للبيانات وضغط لاتخاذ قرار. يستحق الطلب تحققًا إضافيًا، دون اعتبار كل إعلان وظيفة احتياليًا.",
      indicators: [
        { category: "job_offer", evidence: "براتب مرتفع", source: "text", severity: "low", description: "الوعد بعائد مرتفع إشارة سياقية، وتزداد أهميته مع غموض العرض وطلب البيانات." },
        { category: "personal_data", evidence: "أرسل بياناتك الشخصية قبل أن نشرح تفاصيل الوظيفة", source: "text", severity: "medium", description: "طلب بيانات مبكرًا قبل تقديم تفاصيل يمكن التحقق منها يستحق الحذر." },
        { category: "urgency", evidence: "احجز مكانك اليوم", source: "text", severity: "low", description: "صياغة تضغط على المتلقي لتسريع قراره، ولا تكفي وحدها للحكم." }
      ],
      url_analysis: [],
      recommendations: ["اطلب وصفًا واضحًا للوظيفة والجهة قبل مشاركة بياناتك.", "تحقق من وجود الإعلان عبر قنوات الجهة الرسمية.", "لا ترسل وثائق شخصية أو تدفع رسومًا قبل التحقق المستقل."],
      limitations: [...demoLimitations, "لا يثبت اسم الجهة أو مصدر الرسالة هوية المرسل."]
    }
  },
  {
    id: "low",
    input: {
      message_text: "مرحبًا، تم تحديد موعد اجتماع الفريق غدًا الساعة العاشرة صباحًا. يُرجى تجهيز الملاحظات، وعدم مشاركة معلومات شخصية في المجموعة.",
      url: null,
      source: "email"
    },
    report: {
      request_id: "demo-ordinary-message",
      risk_level: "low",
      summary: "هذا مثال لرسالة تنظيمية اعتيادية لا يتضمن تقريرها مؤشرات قوية للاشتباه. المستوى المنخفض لا يثبت هوية المرسل ولا يضمن سلامة كل تفاعل.",
      indicators: [],
      url_analysis: [],
      recommendations: ["تأكد أن سياق الرسالة يتوافق مع علاقتك بالمرسل.", "إذا ظهر طلب غير معتاد لاحقًا، تحقق منه عبر قناة مستقلة."],
      limitations: [...demoLimitations, "التقرير يصف المحتوى الظاهر فقط، ولا يتحقق من الحساب الذي أرسل الرسالة."]
    }
  },
  {
    id: "inconclusive",
    input: { message_text: null, url: "https://192.0.2.10/verify", source: null },
    report: {
      request_id: "demo-url-only",
      risk_level: "inconclusive",
      summary: "وجود عنوان IP داخل رابط دون سياق كافٍ لا يسمح بتقييم مسؤول. يعرض المثال الخاصية المرئية مع توضيح أن هذا المؤشر وحده لا يثبت الاحتيال.",
      indicators: [
        { category: "ip_address", evidence: "192.0.2.10", source: "url", severity: "low", description: "اسم المضيف عنوان IP بدل اسم نطاق. يحتاج هذا المؤشر إلى سياق وأدلة أخرى." }
      ],
      url_analysis: [
        { hostname: "192.0.2.10", display_url: "https://192.0.2.10/verify", findings: ["عنوان IP من نطاق مخصص للأمثلة التوثيقية.", "لم يُجرَ اتصال HTTP أو DNS، ولا تتوفر معلومات عن محتوى الصفحة."] }
      ],
      recommendations: ["اطلب سياقًا واضحًا يشرح الغرض من الرابط.", "تحقق من العنوان الصحيح عبر قناة رسمية مستقلة.", "لا تدخل بيانات حساسة اعتمادًا على شكل الرابط وحده."],
      limitations: [...demoLimitations, "قلة السياق تعني عدم كفاية الأدلة، ولا تعني أن الرابط آمن أو احتيالي."]
    }
  }
];

export function findSample(payload) {
  return SAMPLES.find(sample => ["message_text", "url", "source"].every(key => (sample.input[key] || null) === (payload[key] || null)));
}
