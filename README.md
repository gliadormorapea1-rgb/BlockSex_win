# Hisn Windows

تطبيق Windows لإدارة سياسات الحظر والحماية من خلال واجهة واحدة ومحرك حماية يعمل كخدمة Windows في الخلفية.

## طريقة التثبيت

1. نزّل ملف **HisnWindows-Installer.exe** من GitHub Actions.
2. شغّل المثبّت بصلاحيات Administrator.
3. يتأكد المثبّت من وجود **.NET 8 Desktop Runtime x64**؛ إذا لم يكن موجودًا، ينزّله من خوادم Microsoft الرسمية ويتحقق من التوقيع الرقمي قبل تثبيته.
4. يثبت خدمة **HisnWindowsEngine** ويضبط استعادتها تلقائيًا عند تعطلها.
5. افتح Hisn Windows وسجّل الدخول أو أنشئ كلمة مرور المشرف.

يلزم اتصال بالإنترنت أثناء التثبيت فقط إذا لم يكن .NET Desktop Runtime موجودًا مسبقًا.

## بنية التطبيق

- واجهة واحدة مبنية باستخدام Electron وReact.
- خدمة Windows واحدة مسؤولة عن تنفيذ السياسات بصلاحيات النظام، وتستمر بعد إغلاق الواجهة.
- قناة اتصال محلية عبر Named Pipe مع إعادة محاولة الاتصال عند بدء الخدمة أو انشغال القناة.
- ملفات المحرك ومساعد التحقق من إزالة التثبيت تستخدم Runtime .NET مشتركًا بدل تضمين نسخة Runtime مستقلة داخل كل ملف تنفيذي.
- بيانات الحماية وكلمة المرور محفوظة في `C:\ProgramData\HisnWindows` وتظل خارج مجلد التطبيق عند التحديث.

## بناء نسخة Windows

المتطلبات: Node.js 22 و.NET SDK 8.

```powershell
dotnet publish engine/Hisn.Engine/Hisn.Engine.csproj --configuration Release --runtime win-x64 --self-contained false -p:PublishSingleFile=true --output engine/publish
dotnet publish engine/Hisn.UninstallGuard/Hisn.UninstallGuard.csproj --configuration Release --runtime win-x64 --self-contained false -p:PublishSingleFile=true --output engine/uninstall-publish
npm install
npm run lint
npm run desktop:dist
```

ملف المثبّت الناتج يوجد في `release/`. سير عمل GitHub Actions **Build Hisn Windows installer** هو مسار البناء الوحيد الذي ينتج مثبّت المستخدم.

## حدود الحماية

- واجهة المستخدم ليست هي جهة تنفيذ الحماية؛ الخدمة مستقلة وتعمل في الخلفية.
- بعض الضوابط تعتمد على Windows hosts وسياسات المتصفحات وقواعد Windows Firewall، ولكل طبقة حدودها.
- حظر العمليات بحسب الاسم أو المسار ليس بديلًا عن AppLocker أو WDAC.
- الحماية لا تمنع مالك الجهاز أو مسؤول Windows المحلي من تجاوز النظام باستخدام صلاحياته أو بيئة استرداد أو إعادة تثبيت Windows.
- لا يُعتبر أي خيار حماية فعالًا لمجرد تشغيل الخدمة؛ يجب التحقق من نتيجة تطبيق السياسة والاختبار على الجهاز المستهدف.

## التطوير

```powershell
npm install
npm run dev
```

لتشغيل واجهة سطح المكتب أثناء التطوير بعد تجهيز المحرك:

```powershell
npm run desktop:dev
```
