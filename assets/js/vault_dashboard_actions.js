function toggleVaultMobileMenu(){const menu=document.getElementById('vault-mobile-menu');const toggle=document.querySelector('.vault-mobile-menu-toggle');if(!menu||!toggle)return;const open=menu.classList.toggle('mobile-open');toggle.setAttribute('aria-expanded',open?'true':'false');}
function returnToVaultList(){var params=new URLSearchParams(window.location.search);params.set('pane','records');params.delete('status');params.delete('field');window.location.href='index.php?'+params.toString();}
function prepareVaultEditNode(){document.getElementById('edit-entry-id').value=document.getElementById('det-delete-id').value;var editFolder=document.getElementById('edit-folder');if(editFolder){var currentFolder=document.getElementById('det-folder');editFolder.value=currentFolder?currentFolder.textContent:'';if(!editFolder.value)editFolder.value=new URLSearchParams(window.location.search).get('vault_folder')||'';}document.getElementById('edit-label').value=document.getElementById('det-label').textContent;const u=document.getElementById('det-username').textContent;document.getElementById('edit-username').value=(u==='[None Stored]')?'':u;document.getElementById('edit-password').value=document.getElementById('det-password').value;const url=document.getElementById('det-url');document.getElementById('edit-url').value=url.hasAttribute('href')?url.href:'';document.getElementById('edit-notes').value=document.getElementById('det-notes').textContent==='[No Notes]'?'':document.getElementById('det-notes').textContent;switchVaultTab('edit');}
function copyVaultString(buttonElement,targetSecretText){if(!navigator.clipboard){alert('Clipboard API unsupported by your active browser connection environment.');return;}navigator.clipboard.writeText(targetSecretText).then(()=>{const old=buttonElement.style.background;buttonElement.style.background='#2b8a3e';setTimeout(()=>buttonElement.style.background=old,800);}).catch(err=>{console.error('Secure data copy operational failure:',err);alert('Copy transaction aborted by browser security profile restrictions.');});}
window.addEventListener('DOMContentLoaded',()=>{switchVaultTab(document.body.getAttribute('data-active-pane') || 'view');var csrfMeta=document.querySelector('meta[name="csrf-token"]');var csrf=csrfMeta?csrfMeta.content:'';var message=document.getElementById('passkey-message');function showPasskeyMessage(text,ok){if(!message)return;message.textContent=text;message.className=ok?'success':'error';message.style.display='block';}document.querySelectorAll('.remove-passkey').forEach(function(button){button.addEventListener('click',async function(){if(button.disabled)return;if(!window.confirm('Remove this passkey? This device will no longer be able to unlock SentryIQ.'))return;button.disabled=true;try{var response=await fetch('passkey_auth.php',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'delete',csrf_token:csrf,credential_id:button.dataset.credential})});var result=await response.json();if(!response.ok||result.status!=='ok')throw new Error(result.message||'Unable to remove the passkey.');window.location.reload();}catch(error){showPasskeyMessage(error&&error.message?error.message:'Unable to remove the passkey.',false);button.disabled=false;}});});});

document.addEventListener('click',function(event){
    var button=event.target.closest('[data-vault-password-generator]');
    if(!button)return;
    var form=button.closest('form');
    var input=form?form.querySelector('input[name="password"]'):null;
    var lengthInput=form?form.querySelector('[data-vault-password-length]'):null;
    var length=lengthInput?Number(lengthInput.value):24;
    if(!input||typeof window.generateVaultPassword!=='function')return;
    try{
        input.value=window.generateVaultPassword(length);
        input.dispatchEvent(new Event('input',{bubbles:true}));
        input.focus();
        button.textContent='Generated secure password';
        button.setAttribute('aria-live','polite');
    }catch(error){
        button.textContent='Secure generator unavailable';
        button.setAttribute('aria-live','polite');
        console.error('Secure password generation failed.');
    }
});
