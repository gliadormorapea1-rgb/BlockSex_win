!include "FileFunc.nsh"

; electron-builder generates the new uninstaller immediately before compiling
; the installer. Preserve a copy so customInit can replace the legacy on-disk
; uninstaller before electron-builder invokes it for an in-place upgrade.
!ifndef BUILD_UNINSTALLER
  !if /FileExists "${UNINSTALLER_OUT_FILE}"
    !system 'copy /Y "${UNINSTALLER_OUT_FILE}" "${PROJECT_DIR}\installer\upgrade-uninstaller.exe" >nul'
  !endif
!endif

!macro customInit
  ; During an upgrade, replace the installed uninstaller with the current
  ; build's uninstaller. The replacement understands --updated and performs
  ; password verification without clearing the user's active policy.
  ${if} ${isUpdated}
    IfFileExists "$INSTDIR\${UNINSTALL_FILENAME}" 0 upgrade_uninstaller_missing
    CreateDirectory "$INSTDIR\resources"
    SetOutPath "$PLUGINSDIR"
    File /oname=HisnWindows-install-runtime.ps1 "${PROJECT_DIR}\installer\install-runtime.ps1"
    CopyFiles /SILENT "$PLUGINSDIR\HisnWindows-install-runtime.ps1" "$INSTDIR\resources\install-runtime.ps1"
    IfErrors upgrade_runtime_copy_failed
    SetOutPath "$PLUGINSDIR\hisn-upgrade-engine"
    File /r "${PROJECT_DIR}\engine\publish\*.*"
    CreateDirectory "$INSTDIR\resources\engine\upgrade-helper"
    CopyFiles /SILENT "$PLUGINSDIR\hisn-upgrade-engine\*.*" "$INSTDIR\resources\engine\upgrade-helper"
    IfErrors upgrade_helper_copy_failed
    IfFileExists "$INSTDIR\resources\engine\upgrade-helper\Hisn.Engine.exe" 0 upgrade_helper_missing
    !if /FileExists "${PROJECT_DIR}\installer\upgrade-uninstaller.exe"
      SetOutPath "$PLUGINSDIR"
      File /oname=HisnWindows-Upgrade-Uninstaller.exe "${PROJECT_DIR}\installer\upgrade-uninstaller.exe"
      CopyFiles /SILENT "$PLUGINSDIR\HisnWindows-Upgrade-Uninstaller.exe" "$INSTDIR\${UNINSTALL_FILENAME}"
      IfErrors upgrade_uninstaller_copy_failed
      Goto upgrade_init_done
      upgrade_uninstaller_copy_failed:
        MessageBox MB_ICONSTOP "تعذر تجهيز برنامج الإزالة المصحح. لم يتم تغيير النسخة المثبتة."
        Abort
    !else
      MessageBox MB_ICONSTOP "ملف ترقية برنامج الإزالة غير موجود. لم يتم تغيير النسخة المثبتة."
      Abort
    !endif
    Goto upgrade_init_done
    upgrade_runtime_copy_failed:
      MessageBox MB_ICONSTOP "تعذر تجهيز بيئة تشغيل التحديث. لم يتم تغيير النسخة المثبتة."
      Abort
    upgrade_helper_copy_failed:
      MessageBox MB_ICONSTOP "تعذر تجهيز أداة التحقق من كلمة المرور. لم يتم تغيير النسخة المثبتة."
      Abort
    upgrade_helper_missing:
      MessageBox MB_ICONSTOP "ملف أداة التحقق من كلمة المرور غير موجود بعد التجهيز. أُوقف التحديث بأمان."
      Abort
    upgrade_uninstaller_missing:
      MessageBox MB_ICONSTOP "تعذر العثور على برنامج إزالة النسخة الحالية. أُوقف التحديث دون حذف بيانات الحماية."
      Abort
    upgrade_init_done:
  ${endIf}
!macroend

!macro customInstall
  DetailPrint "Checking the shared .NET Desktop Runtime..."
  IfFileExists "$INSTDIR\resources\install-runtime.ps1" runtime_script_present
    MessageBox MB_ICONSTOP "ملف تجهيز بيئة التشغيل غير موجود. أُلغيت العملية."
    Abort
  runtime_script_present:
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\resources\install-runtime.ps1"'
  Pop $0
  StrCmp $0 "0" runtime_ready
    MessageBox MB_ICONSTOP "تعذر تثبيت بيئة تشغيل .NET المطلوبة. تأكد من اتصال الإنترنت ثم أعد المحاولة."
    Abort
  runtime_ready:

  DetailPrint "Installing Hisn Windows protection service..."
  IfFileExists "$INSTDIR\resources\engine\Hisn.Engine.exe" engine_present
    MessageBox MB_ICONSTOP "ملف محرك الحماية غير موجود داخل ملفات التثبيت. أُلغيت العملية."
    Abort
  engine_present:

  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop HisnWindowsEngine'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete HisnWindowsEngine'
  Pop $0
  Sleep 2000

  nsExec::ExecToLog '"$SYSDIR\sc.exe" create HisnWindowsEngine binPath= $\"$INSTDIR\resources\engine\Hisn.Engine.exe$\" start= auto obj= LocalSystem DisplayName= "Hisn Windows Protection Engine"'
  Pop $0
  StrCmp $0 "0" service_created
    MessageBox MB_ICONSTOP "تعذر تسجيل خدمة الحماية (sc create). رمز الخطأ: $0"
    Abort
  service_created:

  nsExec::ExecToLog '"$SYSDIR\sc.exe" description HisnWindowsEngine "Hisn Windows native protection engine"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" failure HisnWindowsEngine reset= 86400 actions= restart/5000/restart/15000/restart/30000'
  Pop $0
  StrCmp $0 "0" recovery_configured
    MessageBox MB_ICONSTOP "تعذر إعداد الاستعادة التلقائية لخدمة الحماية. رمز الخطأ: $0"
    Abort
  recovery_configured:
  nsExec::ExecToLog '"$SYSDIR\sc.exe" failureflag HisnWindowsEngine 1'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" start HisnWindowsEngine'
  Pop $0
  StrCmp $0 "0" service_start_requested
    MessageBox MB_ICONSTOP "تعذر تشغيل خدمة الحماية (sc start). رمز الخطأ: $0. راجع سجل Windows."
    Abort
  service_start_requested:
  Sleep 3000
  DetailPrint "Hisn Windows protection service start requested."
!macroend

!macro customUnInstall
  DetailPrint "Checking the shared .NET Desktop Runtime before uninstall..."
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\resources\install-runtime.ps1"'
  Pop $0
  StrCmp $0 "0" uninstall_runtime_ready
    MessageBox MB_ICONSTOP "تعذر تجهيز بيئة تشغيل التحقق. لم يتم تغيير البرنامج."
    Abort
  uninstall_runtime_ready:

  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "--updated" $R1
  ${IfNot} ${Errors}
    DetailPrint "Authorizing in-place update with the existing administrator password..."
    ExecWait '"$INSTDIR\resources\engine\upgrade-helper\Hisn.Engine.exe" --authorize-upgrade' $0
    StrCmp $0 "0" update_authorized
      MessageBox MB_ICONSTOP "تعذر التحقق من كلمة مرور المشرف. تم إيقاف التحديث ورُفضت إزالة النسخة الحالية. رمز الخطأ: $0"
      Abort
    update_authorized:
  ${Else}
    DetailPrint "Verifying administrator password before uninstall..."
    ExecWait '"$INSTDIR\resources\engine\Hisn.Engine.exe" --authorize-uninstall' $0
    StrCmp $0 "0" uninstall_authorized
    StrCmp $0 "2" uninstall_user_cancelled
    StrCmp $0 "3" uninstall_bad_password
    StrCmp $0 "5" uninstall_cleanup_cancelled
      MessageBox MB_ICONSTOP "تعذر إكمال التحقق أو الاتصال بخدمة الحماية. لم تتم إزالة Hisn Windows. رمز الخطأ: $0"
      Abort
    uninstall_bad_password:
      MessageBox MB_ICONSTOP "كلمة مرور المشرف غير صحيحة. لم تتم إزالة Hisn Windows."
      Abort
    uninstall_cleanup_cancelled:
      MessageBox MB_ICONSTOP "أُلغيت الإزالة لأن تنظيف إعدادات الحماية لم يكتمل."
      Abort
    uninstall_user_cancelled:
      Abort
    uninstall_authorized:
  ${EndIf}

  DetailPrint "Stopping Hisn Windows protection service..."
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop HisnWindowsEngine'
  Pop $0
  Sleep 2000
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete HisnWindowsEngine'
  Pop $0
!macroend

Function .onGUIEnd
  nsExec::ExecToLog '"$SYSDIR\sc.exe" start HisnWindowsEngine'
  Pop $0
FunctionEnd

!macro customUnInit
  nsExec::ExecToLog '"$SYSDIR\sc.exe" start HisnWindowsEngine'
  Pop $0
!macroend
